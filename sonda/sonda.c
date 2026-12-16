/* ===========================================================================
 * sonda.c — Sonda pasiva de deteccion de elementos de red inseguros
 *           desde el punto de vista postcuantico.
 *
 * TFG — Pablo Marugan Bastante — GITST, EPS-UAM
 * Tutor: Jorge E. Lopez de Vergara
 *
 * BLOQUE 1: captura y diseccion hasta la capa IP (Ethernet, VLAN, Linux
 *           SLL/SLL2, loopback y RAW; IPv4 e IPv6).
 * BLOQUE 2: diseccion de la cabecera TCP y filtro por puertos (uno, una
 *           lista, los de TLS implicito con -p tls, o todos con -p all).
 * BLOQUE 3: tabla de flujos y reensamblado TCP de los registros TLS
 *           del inicio de cada sentido.
 * BLOQUE 4: lectura de ClientHello / HelloRetryRequest / ServerHello
 *           (supported_groups y key_share), y en TLS 1.2 del
 *           ServerKeyExchange; clasificacion de la conexion, el cliente y
 *           el servidor segun la tabla grupos_pqc.csv.
 * BLOQUE 5: salida NDJSON (una linea por conexion, al estilo de TLScensus)
 *           y estado acumulado por servidor.
 * BLOQUE 6: respuestas que no son un ServerHello: Alert del servidor y
 *           cierre de la conexion (FIN o RST) tras el ClientHello.
 * BLOQUE 7: filtro BPF o en el codigo (-F), expulsion de flujos inactivos.
 * BLOQUE 8: STARTTLS (SMTP, IMAP, POP3, FTP, PostgreSQL).
 * BLOQUE 9: QUIC (descifrado de los paquetes Initial, v1 y v2).
 * BLOQUE 10: resumen final al estilo de TLScensus: contadores de cada caso
 *           con su significado y su porcentaje (con la base indicada).
 *
 * Compilar:  gcc -Wall -Wextra -std=gnu11 -o sonda sonda.c -lpcap -lcrypto
 * Ejecutar:  ./sonda -f traza.pcap [-p 443] [-g grupos_pqc.csv] [-o salida.ndjson]
 *            ./sonda -f traza.pcap -t          (texto legible en lugar de JSON)
 *            sudo ./sonda -i eth0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <getopt.h>
#include <inttypes.h>
#include <time.h>
#include <sys/time.h>
#include <sys/socket.h>     /* AF_INET, AF_INET6                           */

#include <pcap.h>
#include <openssl/evp.h>        /* BLOQUE 9: AES-128 (ECB y GCM) para QUIC  */
#include <openssl/hmac.h>       /* BLOQUE 9: HMAC-SHA256 para HKDF          */
#include <arpa/inet.h>      /* ntohs, ntohl, inet_ntop */

/* Tipos de enlace que puede no definir una libpcap antigua */
#ifndef DLT_LINUX_SLL2
#define DLT_LINUX_SLL2  276
#endif
#ifndef DLT_IPV4
#define DLT_IPV4        228
#endif
#ifndef DLT_IPV6
#define DLT_IPV6        229
#endif

/* --- constantes -------------------------------------------------------- */
#define ETH_HLEN        14      /* cabecera Ethernet: siempre 14 bytes      */
#define SLL_HLEN        16      /* Linux "cooked" v1 (captura con -i any)   */
#define SLL2_HLEN       20      /* Linux "cooked" v2 (libpcap >= 1.10)      */
#define NULL_HLEN        4      /* loopback BSD/Windows: familia (4 bytes)  */
#define VLAN_HLEN        4      /* cada etiqueta 802.1Q anade 4 bytes       */
#define MAX_VLAN         2      /* admitimos QinQ (doble etiqueta)          */

#define ETHERTYPE_IPV4  0x0800
#define ETHERTYPE_ARP   0x0806
#define ETHERTYPE_VLAN  0x8100  /* 802.1Q                                   */
#define ETHERTYPE_QINQ  0x88A8  /* 802.1ad                                  */
#define ETHERTYPE_IPV6  0x86DD

#define IPPROTO_TCP_     6
#define IPPROTO_UDP_    17

#define IP_OFFMASK  0x1FFF      /* 13 bits bajos del campo flags+offset     */
#define IP_MF       0x2000      /* flag "more fragments"                    */
#define IP6_HLEN        40      /* cabecera IPv6 fija                       */

#define TCP_HLEN_MIN    20      /* cabecera TCP sin opciones                */

/* Flags TCP (byte 13 de la cabecera) */
#define TH_FIN  0x01
#define TH_SYN  0x02
#define TH_RST  0x04
#define TH_PSH  0x08
#define TH_ACK  0x10

#define TLS_HANDSHAKE   22      /* tipo de registro TLS: handshake (0x16)   */
#define TLS_REC_HLEN     5      /* cabecera de registro: tipo+version+long  */
#define TLS_REC_MAX  (16384 + TLS_REC_HLEN)  /* registro TLS mas grande     */

#define STREAM_MAX  (2 * TLS_REC_MAX)    /* bytes guardados por sentido: caben
                                          dos registros (por el HelloRetryRequest) */
#define N_CUBETAS     4096      /* tamano de la tabla hash de servidores    */
/* BLOQUE 7: la tabla de flujos tiene que aguantar todas las conexiones
 * abiertas a la vez en el enlace (decenas de miles en una red real).
 * Con 4096 cubetas las listas se alargaban y cada busqueda era lenta.   */
#define N_CUBETAS_FLUJOS 65536
/* BLOQUE 7: expulsion de flujos. Un flujo sin paquetes durante
 * INACTIVIDAD_S segundos (tiempo de la captura) se cierra: informa de lo
 * pendiente y se libera. Asi la memoria no crece sin limite con las
 * conexiones que terminan sin FIN/RST visibles. Se revisa la tabla cada
 * REVISION_S segundos.                                                   */
#define INACTIVIDAD_S 120
#define REVISION_S    10

/* Tipos de registro y de mensaje TLS */
#define TLS_CCS          20     /* ChangeCipherSpec                         */
#define TLS_ALERT        21     /* Alert: nivel (1) + descripcion (1)       */
#define TLS_HS_CLIENT_HELLO        1
#define TLS_HS_SERVER_HELLO        2
#define TLS_HS_SERVER_KEY_EXCHANGE 12   /* solo TLS <= 1.2                  */
#define TLS_HS_SERVER_HELLO_DONE   14   /* solo TLS <= 1.2                  */
#define TLS_HS_HLEN      4      /* cabecera de mensaje: tipo (1) + long (3) */

/* Extensiones que nos interesan */
#define EXT_SUPPORTED_GROUPS    10
#define EXT_SUPPORTED_VERSIONS  43
#define EXT_KEY_SHARE           51

#define MAX_GRUPOS      64      /* grupos por ClientHello que guardamos     */
#define MAX_TABLA      512      /* filas maximas de grupos_pqc.csv          */

/* --- cabeceras ---------------------------------------------------------
 * Usamos structs empaquetados para mapearlos directamente sobre el buffer.
 * __attribute__((packed)) impide que el compilador inserte relleno.
 */
struct eth_hdr {
    uint8_t  dst[6];
    uint8_t  src[6];
    uint16_t type;
} __attribute__((packed));

struct vlan_hdr {
    uint16_t tci;           /* prioridad (3b) + DEI (1b) + VLAN ID (12b)    */
    uint16_t type;          /* el EtherType verdadero                        */
} __attribute__((packed));

struct ip_hdr {
    uint8_t  vhl;           /* version (4b alto) + IHL (4b bajo)            */
    uint8_t  tos;
    uint16_t len;           /* longitud total, cabecera incluida            */
    uint16_t id;
    uint16_t off;           /* flags (3b) + offset de fragmento (13b)       */
    uint8_t  ttl;
    uint8_t  proto;
    uint16_t sum;
    uint8_t  src[4];
    uint8_t  dst[4];
} __attribute__((packed));

#define IP_V(h)   (((h)->vhl) >> 4)
#define IP_HL(h)  ((((h)->vhl) & 0x0F) * 4)   /* en bytes, no en palabras   */

/* Cabecera IPv6 (RFC 8200). Es de tamano fijo (40 B); lo variable va en
 * las cabeceras de extension, encadenadas por el campo "next header".     */
struct ip6_hdr_ {
    uint32_t vtc_flow;      /* version (4b) + clase de trafico + etiqueta   */
    uint16_t plen;          /* longitud de lo que va DETRAS de estos 40 B   */
    uint8_t  nxt;           /* siguiente cabecera (6 = TCP, 17 = UDP...)    */
    uint8_t  hlim;
    uint8_t  src[16];
    uint8_t  dst[16];
} __attribute__((packed));

/* Cabecera TCP (RFC 9293). Igual que en IP, la longitud de la cabecera va
 * en palabras de 32 bits: el "data offset" son los 4 bits altos del byte 12.
 * Puede haber opciones (MSS, timestamps, SACK...), asi que NUNCA asumir 20. */
struct tcp_hdr {
    uint16_t sport;
    uint16_t dport;
    uint32_t seq;           /* numero de secuencia del primer byte de datos  */
    uint32_t ack;
    uint8_t  off;           /* data offset (4b alto) + reservado (4b bajo)   */
    uint8_t  flags;         /* CWR ECE URG ACK PSH RST SYN FIN               */
    uint16_t win;
    uint16_t sum;
    uint16_t urp;
} __attribute__((packed));

#define TCP_HL(h) ((((h)->off) >> 4) * 4)       /* en bytes                  */

/* --- flujos (BLOQUE 3) ---------------------------------------------------
 * Un flujo es una conexion TCP: el mismo par (IP:puerto, IP:puerto) en los
 * dos sentidos. Para que los paquetes de ida y de vuelta caigan en el mismo
 * flujo, la clave se guarda en orden canonico: el extremo "menor" primero.
 * Las direcciones se guardan siempre en 16 bytes: una IPv4 ocupa los 4
 * primeros y el resto queda a cero (la version va aparte en la clave).
 *
 * Cada sentido tiene su propio buffer de reensamblado. Solo guardamos los
 * primeros registros TLS de cada sentido: en el cliente el ClientHello y en
 * el servidor el ServerHello (y en TLS 1.2 hasta el ServerKeyExchange).
 */
struct sentido {
    int       tiene_isn;    /* sabemos donde empieza el flujo de datos      */
    uint32_t  isn;          /* seq del primer byte de datos (ISN + 1)        */
    uint8_t  *buf;          /* bytes recibidos, colocados por posicion       */
    uint8_t  *mapa;         /* 1 bit por byte: 1 = ya recibido               */
    uint32_t  contiguos;    /* bytes seguidos disponibles desde el 0         */
    uint32_t  inicio;       /* donde empieza el siguiente registro por leer */
    int       segmentos;    /* segmentos con datos que han aportado algo    */
    int       fin;          /* no hay nada mas que leer en este sentido     */
};

/* --- lo que se extrae de cada mensaje (BLOQUE 4) ------------------------ */
struct client_hello {
    int      ofrece_tls13;              /* supported_versions contiene 1.3  */
    char     sni[256];
    uint16_t grupos[MAX_GRUPOS];        /* supported_groups: lo que SABE    */
    int      n_grupos;
    uint16_t ks_grupo[MAX_GRUPOS];      /* key_share: para que MANDA clave  */
    uint16_t ks_long[MAX_GRUPOS];
    int      n_ks;
};

struct server_hello {
    uint16_t version;                   /* version negociada                */
    uint16_t suite;                     /* cipher suite elegida             */
    int      es_hrr;                    /* HelloRetryRequest                */
    uint16_t grupo;                     /* grupo elegido (o pedido, si HRR) */
    uint16_t long_clave;                /* 0 en un HRR: no lleva clave      */
};

/* Que hemos sabido del intercambio de claves en TLS 1.2 */
enum ske { SKE_NADA = 0, SKE_CURVA, SKE_DHE, SKE_SIN };  /* SIN: no hubo SKE (RSA) */

struct flujo {
    uint8_t  ipv;                       /* 4 o 6                            */
    uint8_t  ip_a[16], ip_b[16];        /* orden canonico: (ip_a,puerto_a) <= (ip_b,puerto_b) */
    uint16_t puerto_a, puerto_b;
    struct sentido dir[2];  /* 0: a -> b    1: b -> a                       */
    struct flujo *sig;      /* siguiente en la misma cubeta                 */
    struct timeval t_primero, t_ultimo; /* primer y ultimo paquete visto    */
    int      fin_visto[2];  /* FIN de cada sentido                          */

    int      dir_cliente;   /* sentido del cliente, -1 si aun no se sabe    */
    struct client_hello ch[2];   /* el 2o solo si hubo HelloRetryRequest     */
    int      n_ch;
    struct server_hello hrr, sh;
    int      hay_hrr, hay_sh;
    int      esperando_ske; /* TLS 1.2: vimos el ServerHello, falta el SKE  */
    enum ske tipo_ske;
    uint16_t grupo_tls12;   /* curva del ServerKeyExchange                  */
    int      terminado;     /* ya clasificado: ignorar el resto del flujo  */
    /* BLOQUE 6: el servidor no contesto con un ServerHello */
    int      hay_alerta;    /* mando un Alert en claro                      */
    uint8_t  alerta_nivel;  /* 1 = warning, 2 = fatal                        */
    uint8_t  alerta_desc;   /* codigo de la alerta (40 = handshake_failure)  */
    char     cierre_srv;    /* 'F' = FIN, 'R' = RST, 0 = no cerro            */
    /* BLOQUE 8: STARTTLS (la conexion empieza en claro y pasa a TLS) */
    int8_t   st_proto;      /* ST_SMTP, ST_IMAP... ; 0 = TLS desde el inicio */
    int8_t   st_estado;     /* ST_CLARO, ST_ORDEN, ST_TLS, ST_SIN             */
    int8_t   st_cli;        /* sentido del cliente (el que hizo el SYN)       */
    uint32_t st_marca;      /* bytes del servidor antes de la orden STARTTLS  */
    char     st_tag[32];    /* IMAP: etiqueta de la orden ("a1 STARTTLS")     */
    /* BLOQUE 9: QUIC */
    int8_t   quic;          /* 1 = conexion QUIC (UDP)                         */
    int8_t   q_cli;         /* sentido del cliente                             */
    uint32_t q_version;     /* 1 = QUIC v1 (RFC 9000), 0x6b3343cf = v2         */
    uint8_t  q_clave[2][16], q_iv[2][12], q_hp[2][16];  /* [0] cliente [1] servidor */
};

/* --- tabla de grupos (cargada de grupos_pqc.csv) ------------------------ */
enum clase {
    C_DESCONOCIDO = 0, C_CLASICO, C_PQ, C_HIBRIDO, C_HIBRIDO_OBSOLETO,
    C_EXPERIMENTAL, C_GREASE
};

struct grupo {
    uint16_t   id;
    char       nombre[96];
    enum clase clase;
    uint16_t   long_cliente, long_servidor;
};

static struct grupo grupos[MAX_TABLA];
static int n_grupos_tabla = 0;

/* --- servidores (BLOQUE 5) ----------------------------------------------
 * Por que un servidor elige lo que elige solo se ve juntando conexiones:
 * una sola conexion clasica no dice nada si el cliente no le ofrecio PQ.
 * Por eso cada conexion suma en la ficha de su servidor (IP + puerto) el
 * motivo por el que se clasifico; al final se decide con todas a la vez. */
enum motivo_srv {
    M_SIN_RESPUESTA = 0,    /* no se vio el ServerHello                      */
    M_HRR_PQ,               /* pidio la clave PQ con HelloRetryRequest       */
    M_ELIGIO_PQ,            /* eligio PQ / hibrido directamente              */
    M_VERSION_SIN_PQ,       /* cliente ofrecia TLS 1.3, servidor eligio <=1.2 */
    M_CLAVE_PQ_RECHAZADA,   /* tenia la clave PQ del cliente y eligio clasico */
    M_PQ_SOLO_ANUNCIADO,    /* cliente solo anuncio PQ; servidor no lo pidio */
    M_CLIENTE_SIN_PQ,       /* el cliente no ofrecia PQ                      */
    M_RECHAZA_SOLO_PQ,      /* cliente solo PQ y el servidor manda un Alert  */
    M_CIERRA_SOLO_PQ,       /* cliente solo PQ y el servidor cierra (FIN/RST) */
    M_ALERTA,               /* Alert a un cliente que tambien ofrecia clasico */
    M_CIERRE,               /* cierre ante un cliente que tambien ofrecia clasico */
    N_MOTIVOS
};

static const char *MOTIVO_CODIGO[N_MOTIVOS] = {
    "sin_respuesta", "hrr_pide_pq", "eligio_pq", "version_sin_pq",
    "clave_pq_rechazada", "pq_solo_anunciado", "cliente_sin_pq",
    "rechaza_solo_pq", "cierra_solo_pq", "alerta", "cierre"
};
static const char *MOTIVO_TEXTO[N_MOTIVOS] = {
    "no se vio el ServerHello",
    "lo pidio con HelloRetryRequest",
    "eligio PQ",
    "el cliente ofrecia TLS 1.3 y eligio una version sin PQ",
    "tenia la clave PQ del cliente y eligio clasico",
    "el cliente solo anuncio PQ y el servidor no lo pidio con HRR",
    "el cliente no ofrecia PQ",
    "el cliente solo ofrecia PQ y respondio con un Alert",
    "el cliente solo ofrecia PQ y cerro la conexion",
    "respondio con un Alert, pero el cliente tambien ofrecia clasico",
    "cerro la conexion, pero el cliente tambien ofrecia clasico"
};

#define MAX_NOMBRES_SRV  8      /* SNI distintos que guardamos por servidor  */
#define MAX_GRUPOS_SRV   8      /* grupos elegidos distintos por servidor    */

struct servidor {
    uint8_t  ipv, ip[16];
    uint16_t puerto;
    char     nombres[MAX_NOMBRES_SRV][256];
    int      n_nombres;
    uint16_t grupo[MAX_GRUPOS_SRV];     /* grupos que se le ha visto elegir  */
    uint32_t veces[MAX_GRUPOS_SRV];
    int      n_grupos;
    uint32_t conexiones;
    uint32_t motivo[N_MOTIVOS];         /* cuantas conexiones por cada motivo */
    struct timeval t_primero, t_ultimo;
    struct servidor *sig;
};

static struct servidor *tabla_srv[N_CUBETAS];

/* --- veredicto de una conexion ------------------------------------------ */
struct veredicto {
    const char *conexion;       /* segura | insegura | incompleta | rechazada | sin_respuesta */
    const char *cliente;        /* inseguro | potencialmente_inseguro | seguro */
    const char *cliente_motivo; /* no_ofrece_pq | pq_y_clasico | solo_pq     */
    const char *servidor;       /* inseguro | indeterminado | soporta_pq | fuerza_pq */
    enum motivo_srv motivo;
    const char *pq_status;      /* el estado de TLScensus, para comparar     */
    int         hay_grupo;      /* se sabe que grupo se negocio              */
    uint16_t    grupo;
    const char *fuente_grupo;   /* key_share | server_key_exchange           */
};

static void informe(struct flujo *f);   /* definida en el BLOQUE 4 */
static void resumen_servidor(const char *estado);   /* BLOQUE 10 */
static void imprimir_resumen_pq(void);              /* BLOQUE 10 */

static struct flujo *tabla[N_CUBETAS_FLUJOS];

/* --- estado global ------------------------------------------------------ */
static pcap_t *descr = NULL;
static int enlace = DLT_EN10MB;         /* tipo de enlace de la captura     */
static struct timeval t_paquete;        /* marca de tiempo del paquete actual */

static struct {
    uint64_t total;
    uint64_t truncados;
    uint64_t con_vlan;
    uint64_t no_ip;
    uint64_t arp;
    uint64_t ipv4;
    uint64_t ipv6;
    uint64_t fragmentos;
    uint64_t tso;               /* longitud IP a 0 por segmentation offload */
    uint64_t tcp;
    uint64_t udp;
    uint64_t otros_proto;
    uint64_t tcp_malformados;
    uint64_t tcp_puerto;        /* segmentos de los puertos analizados        */
    uint64_t tcp_con_datos;     /*   ... que llevan datos                    */
    uint64_t tcp_tls_hs;        /*   ... que empiezan por un registro TLS    */
    uint64_t bytes_datos;
    uint64_t flujos;
    uint64_t flujos_cerrados;   /* liberados al ver FIN en los dos sentidos o RST */
    uint64_t flujos_expulsados; /* BLOQUE 7: liberados por inactividad          */
    uint64_t st_flujos, st_tls, st_rechazado, st_sin;   /* BLOQUE 8: STARTTLS */
    uint64_t udp_puerto, q_initial, q_descifrados, q_no_descifrados, q_otra_version,
             q_flujos, q_cierres, q_tramas_raras, q_sin_ch;   /* BLOQUE 9: QUIC */
    uint64_t desordenados;      /* llegan antes que un hueco anterior        */
    uint64_t retransmisiones;   /* no aportan ningun byte nuevo              */
    uint64_t registros_completos;
    uint64_t sin_memoria;
    /* BLOQUE 4 */
    uint64_t tls_malformados;
    uint64_t hs_partidos;       /* mensaje de handshake repartido en varios registros */
    uint64_t long_incorrecta;   /* key_share con longitud distinta de la esperada */
    uint64_t alertas;           /* Alert del servidor en lugar de ServerHello */
    uint64_t cierres;           /* FIN/RST del servidor en lugar de ServerHello */
    uint64_t conexiones;
    uint64_t con_segura, con_insegura, con_rechazada, con_incompleta, con_sin_respuesta;
    uint64_t cli_inseguro, cli_potencial, cli_seguro;
    uint64_t srv_inseguro, srv_indeterminado, srv_soporta_pq, srv_fuerza_pq;
    /* BLOQUE 5 */
    uint64_t servidores;
} est;

static int verbose = 0;
static int modo_texto = 0;      /* -t: texto legible en lugar de JSON      */
/* Puertos a analizar (-p). Un bit por puerto: mirar si un puerto esta en
 * la lista es inmediato, sea cual sea su tamano.                          */
static uint8_t  puertos[65536 / 8];
static int      todos_puertos = 0;      /* -p all: cualquier puerto       */
static char     texto_puertos[256] = "443";
/* BLOQUE 7: donde se filtran los puertos (-F).
 *   bpf:    filtro BPF de libpcap. En vivo lo ejecuta el nucleo, y los
 *           paquetes que no pasan ni se copian a la sonda. Con fichero lo
 *           ejecuta libpcap antes de llamar a analizar_paquete.
 *   codigo: llegan todos los paquetes y se descartan en analizar_paquete,
 *           despues de leer Ethernet, IP y TCP (puerto_activo).
 * Por defecto: bpf en vivo y codigo con fichero (como hasta ahora).     */
static int      filtro_bpf = -1;        /* 1 bpf, 0 codigo, -1 por defecto */
static int      quic_activo = 1;        /* BLOQUE 9: -Q lo desactiva (solo TCP) */
static char     texto_filtro[4400] = "";

static int puerto_activo(uint16_t p) { return todos_puertos || (puertos[p >> 3] >> (p & 7) & 1); }
static void activar_puerto(uint16_t p) { puertos[p >> 3] |= (uint8_t)(1u << (p & 7)); }

/* Puertos con TLS implicito: la conexion empieza directamente con el
 * ClientHello, igual que HTTPS. Los de STARTTLS (25, 587, 143, 110...) no
 * estan: alli TLS empieza despues de un dialogo en claro.                 */
static const struct { uint16_t puerto; const char *servicio; } PUERTOS_TLS[] = {
    {443, "https"}, {465, "smtps"}, {563, "nntps"}, {636, "ldaps"},
    {853, "dns-over-tls"}, {989, "ftps-data"}, {990, "ftps"}, {992, "telnets"},
    {993, "imaps"}, {994, "ircs"}, {995, "pop3s"}, {5061, "sip-tls"},
    {5223, "xmpp-tls"}, {5671, "amqps"}, {6697, "ircs"}, {8443, "https-alt"},
    {8883, "mqtts"}, {9093, "kafka-tls"}
};
#define N_PUERTOS_TLS (sizeof PUERTOS_TLS / sizeof PUERTOS_TLS[0])

/* BLOQUE 8: puertos con STARTTLS. La conexion empieza en texto plano; el
 * cliente pide pasar a TLS con una orden y, si el servidor acepta, el
 * siguiente byte de cada sentido ya es TLS (el ClientHello y el
 * ServerHello de siempre).
 *   SMTP  (25, 587):  "STARTTLS"          -> "220 ..."
 *   IMAP  (143):      "a1 STARTTLS"       -> "a1 OK ..."
 *   POP3  (110):      "STLS"              -> "+OK ..."
 *   FTP   (21):       "AUTH TLS"          -> "234 ..."
 *   PostgreSQL (5432): SSLRequest (8 bytes binarios) -> 'S'
 * No se cubren XMPP (5222, XML) ni LDAP (389, orden binaria ASN.1).     */
enum { ST_NADA = 0, ST_SMTP, ST_IMAP, ST_POP3, ST_FTP, ST_PGSQL };
enum { ST_CLARO = 0, ST_ORDEN, ST_TLS, ST_SIN };
static const struct { uint16_t puerto; const char *servicio; int proto; } PUERTOS_STARTTLS[] = {
    {21, "ftp", ST_FTP}, {25, "smtp", ST_SMTP}, {110, "pop3", ST_POP3},
    {143, "imap", ST_IMAP}, {587, "submission", ST_SMTP}, {5432, "postgresql", ST_PGSQL}
};
#define N_PUERTOS_STARTTLS (sizeof PUERTOS_STARTTLS / sizeof PUERTOS_STARTTLS[0])
static const char *NOMBRE_ST[] = {"", "smtp", "imap", "pop3", "ftp", "postgresql"};

static int proto_starttls(uint16_t p)
{
    for (size_t i = 0; i < N_PUERTOS_STARTTLS; i++)
        if (PUERTOS_STARTTLS[i].puerto == p) return PUERTOS_STARTTLS[i].proto;
    return ST_NADA;
}

static const char *nombre_servicio(uint16_t p)
{
    for (size_t i = 0; i < N_PUERTOS_TLS; i++)
        if (PUERTOS_TLS[i].puerto == p) return PUERTOS_TLS[i].servicio;
    for (size_t i = 0; i < N_PUERTOS_STARTTLS; i++)
        if (PUERTOS_STARTTLS[i].puerto == p) return PUERTOS_STARTTLS[i].servicio;
    return NULL;
}

/* Lee la opcion -p: "443", "443,993,8443", "8000-8100", "tls", "all" o
 * combinaciones ("tls,8080"). Devuelve -1 si algo no es valido.          */
static int leer_puertos(const char *arg)
{
    char copia[256];
    snprintf(copia, sizeof copia, "%s", arg);
    snprintf(texto_puertos, sizeof texto_puertos, "%s", arg);
    memset(puertos, 0, sizeof puertos);
    for (char *t = strtok(copia, ","); t; t = strtok(NULL, ",")) {
        if (!strcmp(t, "all"))  { todos_puertos = 1; continue; }
        if (!strcmp(t, "tls"))  { for (size_t i = 0; i < N_PUERTOS_TLS; i++) activar_puerto(PUERTOS_TLS[i].puerto); continue; }
        if (!strcmp(t, "starttls")) { for (size_t i = 0; i < N_PUERTOS_STARTTLS; i++) activar_puerto(PUERTOS_STARTTLS[i].puerto); continue; }
        char *fin;
        long a = strtol(t, &fin, 10), b = a;
        if (*fin == '-') b = strtol(fin + 1, &fin, 10);
        if (*fin || a < 1 || b > 65535 || a > b) return -1;
        for (long p = a; p <= b; p++) activar_puerto((uint16_t)p);
    }
    return 0;
}
/* BLOQUE 7: filtro BPF equivalente a -p. Los puertos seguidos se juntan
 * en un "portrange", asi que cualquier lista o rango cabe en el filtro.
 * Se repite con "vlan" porque, tras la etiqueta VLAN, "tcp" y "port" se
 * miran 4 bytes mas adelante. Con -p all solo se pide TCP.
 *
 * Ojo con IPv6: las primitivas "tcp" y "port" de libpcap solo miran el
 * Next Header de la cabecera fija. Si hay cabeceras de extension (Hop-by-
 * Hop, Routing, Destination Options...) el paquete no pasaria, aunque la
 * sonda si sabe recorrerlas. Por eso se dejan pasar los IPv6 cuyo Next
 * Header no es TCP (6), UDP (17) ni ICMPv6 (58), y el codigo decide.
 * Son muy pocos en la practica.                                          */
#define BPF_IPV6_EXT "(ip6 and ip6[6] != 6 and ip6[6] != 17 and ip6[6] != 58)"
static void construir_filtro(char *f, size_t n)
{
    /* BLOQUE 9: con QUIC tambien interesa UDP en los mismos puertos */
    const char *tr = quic_activo ? "(tcp or udp)" : "tcp";
    if (todos_puertos) {
        snprintf(f, n, "%s or " BPF_IPV6_EXT " or (vlan and (%s or " BPF_IPV6_EXT "))", tr, tr);
        return;
    }
    char lista[2048] = "";
    uint32_t p = 1;
    while (p < 65536) {
        if (!puerto_activo((uint16_t)p)) { p++; continue; }
        uint32_t q = p;
        while (q + 1 < 65536 && puerto_activo((uint16_t)(q + 1))) q++;
        size_t l = strlen(lista);
        if (l > sizeof lista - 40) {        /* lista enorme: solo TCP */
            snprintf(f, n, "%s or " BPF_IPV6_EXT " or (vlan and (%s or " BPF_IPV6_EXT "))", tr, tr);
            return;
        }
        if (q == p) snprintf(lista + l, sizeof lista - l, "%sport %u", l ? " or " : "", p);
        else        snprintf(lista + l, sizeof lista - l, "%sportrange %u-%u", l ? " or " : "", p, q);
        p = q + 1;
    }
    snprintf(f, n, "(%s and (%s)) or " BPF_IPV6_EXT
             " or (vlan and ((%s and (%s)) or " BPF_IPV6_EXT "))", tr, lista, tr, lista);
}

static double ahora(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static const char *fichero_grupos = "grupos_pqc.csv";   /* -g              */
static FILE *salida;            /* JSON o texto (stdout o -o fichero)      */
static FILE *info;              /* mensajes y resumen: stderr con JSON     */

/* --- utilidades --------------------------------------------------------- */
static uint16_t leer_be16(const u_char *p) { return (uint16_t)(p[0] << 8 | p[1]); }

/* Direccion IPv4 o IPv6 como texto (inet_ntop ya abrevia la IPv6 con ::) */
static void ip_str(int ipv, const uint8_t *a, char *out, size_t n)
{
    inet_ntop(ipv == 6 ? AF_INET6 : AF_INET, a, out, (socklen_t)n);
}

/* Flags TCP como texto, al estilo de Wireshark: "SYN,ACK" */
static void flags_str(uint8_t f, char *out, size_t n)
{
    out[0] = '\0';
    const struct { uint8_t bit; const char *nom; } t[] = {
        {TH_SYN, "SYN"}, {TH_FIN, "FIN"}, {TH_RST, "RST"},
        {TH_PSH, "PSH"}, {TH_ACK, "ACK"}
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        if (f & t[i].bit) {
            if (out[0]) strncat(out, ",", n - strlen(out) - 1);
            strncat(out, t[i].nom, n - strlen(out) - 1);
        }
    }
}

/* Hash FNV-1a sobre unos bytes (sirve para flujos y para servidores) */
static uint32_t fnv(uint32_t h, const void *datos, size_t n)
{
    const uint8_t *p = datos;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}

/* ======================= BLOQUE 3: flujos ============================ */

static uint32_t hash_flujo(uint8_t ipv, const uint8_t *a, const uint8_t *b,
                           uint16_t pa, uint16_t pb)
{
    uint32_t h = fnv(2166136261u, &ipv, 1);
    h = fnv(h, a, 16);
    h = fnv(h, b, 16);
    h = fnv(h, &pa, 2);
    h = fnv(h, &pb, 2);
    return h % N_CUBETAS_FLUJOS;
}

/* Busca el flujo del paquete y devuelve en *d su sentido. Si no existe y
 * crear != 0 lo crea; si no, devuelve NULL (asi un ACK suelto despues de
 * cerrar la conexion no vuelve a crear un flujo vacio).                    */
static struct flujo *buscar_flujo(uint8_t ipv, const uint8_t *src, uint16_t sport,
                                  const uint8_t *dst, uint16_t dport, int *d, int crear, int quic)
{
    const uint8_t *a = src, *b = dst;
    uint16_t pa = sport, pb = dport;
    *d = 0;
    int cmp = memcmp(src, dst, 16);
    if (cmp > 0 || (cmp == 0 && sport > dport)) {       /* orden canonico */
        a = dst; b = src; pa = dport; pb = sport; *d = 1;
    }
    uint32_t h = hash_flujo(ipv, a, b, pa, pb);
    for (struct flujo *f = tabla[h]; f; f = f->sig)
        if (f->ipv == ipv && f->puerto_a == pa && f->puerto_b == pb && f->quic == quic &&
            !memcmp(f->ip_a, a, 16) && !memcmp(f->ip_b, b, 16))
            return f;
    if (!crear) return NULL;

    struct flujo *f = calloc(1, sizeof *f);
    if (!f) { est.sin_memoria++; return NULL; }
    f->ipv = ipv;
    memcpy(f->ip_a, a, 16); memcpy(f->ip_b, b, 16);
    f->puerto_a = pa; f->puerto_b = pb;
    f->dir_cliente = -1;
    f->quic = (int8_t)quic;
    f->t_primero = f->t_ultimo = t_paquete;
    f->sig = tabla[h];
    tabla[h] = f;
    est.flujos++;
    return f;
}

static void liberar_sentido(struct sentido *s)
{
    free(s->buf);  s->buf  = NULL;
    free(s->mapa); s->mapa = NULL;
}

/* Cierra un flujo: informa de lo pendiente, lo saca de la tabla y libera.
 * Sin esto la tabla crece sin limite en una captura en vivo.             */
static void cerrar_flujo(struct flujo *f)
{
    if (!f->terminado) informe(f);     /* ClientHello sin respuesta, o TLS 1.2 sin SKE */
    if (f->st_proto && f->st_estado < ST_TLS) est.st_sin++;   /* BLOQUE 8: acabo en claro */
    /* BLOQUE 9: QUIC con el ClientHello a medias (p. ej. Chrome abandona
     * la conexion QUIC porque gano TCP y no manda el resto)              */
    if (f->quic && f->n_ch == 0) est.q_sin_ch++;
    uint32_t h = hash_flujo(f->ipv, f->ip_a, f->ip_b, f->puerto_a, f->puerto_b);
    for (struct flujo **pp = &tabla[h]; *pp; pp = &(*pp)->sig)
        if (*pp == f) { *pp = f->sig; break; }
    liberar_sentido(&f->dir[0]);
    liberar_sentido(&f->dir[1]);
    free(f);
}

static void liberar_flujos(void)
{
    for (int i = 0; i < N_CUBETAS_FLUJOS; i++)
        while (tabla[i]) cerrar_flujo(tabla[i]);
}

/* BLOQUE 7: cierra los flujos sin actividad desde hace INACTIVIDAD_S */
static void expulsar_inactivos(void)
{
    static time_t ultima_revision = 0;
    if (ultima_revision == 0) ultima_revision = t_paquete.tv_sec;
    if (t_paquete.tv_sec - ultima_revision < REVISION_S) return;
    ultima_revision = t_paquete.tv_sec;
    for (int i = 0; i < N_CUBETAS_FLUJOS; i++) {
        struct flujo *f = tabla[i];
        while (f) {
            struct flujo *sig = f->sig;
            if (t_paquete.tv_sec - f->t_ultimo.tv_sec > INACTIVIDAD_S) {
                cerrar_flujo(f);
                est.flujos_expulsados++;
            }
            f = sig;
        }
    }
}

/* Coloca un segmento en el buffer de su sentido.
 * La posicion de cada byte dentro del flujo es  seq - isn  (aritmetica de
 * 32 bits sin signo, asi que funciona aunque el numero de secuencia de la
 * vuelta). Esto resuelve a la vez los segmentos desordenados (se colocan en
 * su sitio aunque falte el anterior) y las retransmisiones (se escriben
 * encima de bytes que ya estaban, sin cambiar nada).                       */
static void insertar_segmento(struct sentido *s, uint32_t seq,
                              const u_char *datos, uint32_t len)
{
    if (!s->buf) {
        s->buf  = malloc(STREAM_MAX);
        s->mapa = calloc(STREAM_MAX / 8 + 1, 1);
        if (!s->buf || !s->mapa) { liberar_sentido(s); est.sin_memoria++; return; }
    }

    uint32_t pos = seq - s->isn;
    if (pos >= STREAM_MAX) return;               /* mas alla de lo que guardamos */
    if (len > STREAM_MAX - pos) len = STREAM_MAX - pos;

    int nuevos = 0;
    for (uint32_t i = pos; i < pos + len; i++) {
        if (!(s->mapa[i / 8] & (1u << (i % 8)))) {
            s->mapa[i / 8] |= (uint8_t)(1u << (i % 8));
            nuevos++;
        }
    }
    if (nuevos == 0) { est.retransmisiones++; return; }  /* nada nuevo */
    if (pos > s->contiguos) est.desordenados++;          /* deja un hueco detras */
    memcpy(s->buf + pos, datos, len);
    s->segmentos++;

    /* Avanzar el limite de bytes contiguos (puede saltar varios segmentos
     * de golpe cuando llega el que tapaba un hueco).                       */
    while (s->contiguos < STREAM_MAX &&
           (s->mapa[s->contiguos / 8] & (1u << (s->contiguos % 8))))
        s->contiguos++;
}

/* Mira si el registro TLS que empieza en s->inicio ya esta entero.
 *   1: completo (deja en *rec y *len donde esta y cuanto mide)
 *   0: faltan bytes
 *  -1: lo que hay ahi no es un registro TLS                               */
static int siguiente_registro(struct sentido *s, const uint8_t **rec, uint32_t *len)
{
    if (s->fin || !s->buf) return 0;
    if (s->contiguos < s->inicio + TLS_REC_HLEN) return 0;

    const uint8_t *r = s->buf + s->inicio;
    if (r[0] < TLS_CCS || r[0] > 23 || r[1] != 0x03) return -1;   /* tipos 20..23 */

    uint32_t n = TLS_REC_HLEN + ((uint32_t)r[3] << 8 | r[4]);
    if (s->contiguos < s->inicio + n) return 0;
    *rec = r;
    *len = n;
    return 1;
}

/* ======================= BLOQUE 4: tabla de grupos ===================== */

static enum clase clase_de_texto(const char *t)
{
    if (!strcmp(t, "clasico"))          return C_CLASICO;
    if (!strcmp(t, "pq"))               return C_PQ;
    if (!strcmp(t, "hibrido"))          return C_HIBRIDO;
    if (!strcmp(t, "hibrido_obsoleto")) return C_HIBRIDO_OBSOLETO;
    if (!strcmp(t, "experimental"))     return C_EXPERIMENTAL;
    return C_DESCONOCIDO;
}

static const char *texto_de_clase(enum clase c)
{
    switch (c) {
        case C_CLASICO:          return "clasico";
        case C_PQ:               return "pq";
        case C_HIBRIDO:          return "hibrido";
        case C_HIBRIDO_OBSOLETO: return "hibrido_obsoleto";
        case C_EXPERIMENTAL:     return "experimental";
        case C_GREASE:           return "grease";
        default:                 return "desconocido";
    }
}

/* Lee grupos_pqc.csv. Formato de cada linea (las que empiezan por # y la
 * cabecera se saltan):
 *   id_hex,id_dec,nombre,clase,long_cliente,long_servidor,fuente          */
static int cargar_grupos(const char *ruta)
{
    FILE *fp = fopen(ruta, "r");
    if (!fp) return -1;

    char linea[512];
    while (fgets(linea, sizeof linea, fp) && n_grupos_tabla < MAX_TABLA) {
        if (linea[0] == '#' || strncmp(linea, "id_hex", 6) == 0) continue;

        char *campo[7] = {0};
        int n = 0;
        char *p = linea;
        while (n < 7) {                       /* partir por comas a mano   */
            campo[n++] = p;
            char *coma = strchr(p, ',');
            if (!coma) break;
            *coma = '\0';
            p = coma + 1;
        }
        if (n < 6) continue;                  /* linea incompleta: ignorar */

        struct grupo *g = &grupos[n_grupos_tabla];
        g->id = (uint16_t)strtol(campo[0], NULL, 16);
        snprintf(g->nombre, sizeof g->nombre, "%s", campo[2]);
        g->clase = clase_de_texto(campo[3]);
        g->long_cliente  = (uint16_t)atoi(campo[4]);
        g->long_servidor = (uint16_t)atoi(campo[5]);
        if (g->clase == C_DESCONOCIDO)
            fprintf(stderr, "Aviso: clase '%s' no valida para %s\n", campo[3], campo[0]);
        n_grupos_tabla++;
    }
    fclose(fp);
    return n_grupos_tabla;
}

/* GREASE (RFC 8701): 0x0A0A, 0x1A1A ... 0xFAFA. Se detecta por el patron. */
static int es_grease(uint16_t id)
{
    return (id & 0x0F0F) == 0x0A0A && (id >> 8) == (id & 0xFF);
}

static const struct grupo *buscar_grupo(uint16_t id)
{
    for (int i = 0; i < n_grupos_tabla; i++)
        if (grupos[i].id == id) return &grupos[i];
    return NULL;
}

static enum clase clase_grupo(uint16_t id)
{
    if (es_grease(id)) return C_GREASE;
    const struct grupo *g = buscar_grupo(id);
    return g ? g->clase : C_DESCONOCIDO;
}

/* "Postcuantico" a efectos de seguridad: PQ puro o cualquier hibrido. */
static int es_pq(uint16_t id)
{
    enum clase c = clase_grupo(id);
    return c == C_PQ || c == C_HIBRIDO || c == C_HIBRIDO_OBSOLETO || c == C_EXPERIMENTAL;
}

static const char *nombre_grupo(uint16_t id, char *tmp, size_t n)
{
    const struct grupo *g = buscar_grupo(id);
    if (g) return g->nombre;
    snprintf(tmp, n, es_grease(id) ? "GREASE(0x%04X)" : "0x%04X", id);
    return tmp;
}

/* ======================= BLOQUE 4: lectura de TLS ====================== */

/* Lector con control de limites. Los datos vienen de la red: un campo de
 * longitud falso no puede hacernos leer fuera del buffer. Cualquier
 * lectura que se salga pone err = 1 y a partir de ahi todo devuelve 0.    */
struct lector { const uint8_t *p; uint32_t len, pos; int err; };

static int hay(struct lector *l, uint32_t n)
{
    if (l->err || l->len - l->pos < n) { l->err = 1; return 0; }
    return 1;
}
static uint8_t  leer8 (struct lector *l) { return hay(l, 1) ? l->p[l->pos++] : 0; }
static uint16_t leer16(struct lector *l)
{
    if (!hay(l, 2)) return 0;
    uint16_t v = (uint16_t)(l->p[l->pos] << 8 | l->p[l->pos + 1]);
    l->pos += 2;
    return v;
}
static void saltar(struct lector *l, uint32_t n) { if (hay(l, n)) l->pos += n; }
/* Sub-lector de n bytes: para recorrer una extension sin salirse de ella */
static struct lector sub(struct lector *l, uint32_t n)
{
    struct lector s = { NULL, 0, 0, 1 };
    if (!hay(l, n)) return s;
    s.p = l->p + l->pos; s.len = n; s.err = 0;
    l->pos += n;
    return s;
}

/* random de un HelloRetryRequest: SHA-256("HelloRetryRequest"), RFC 8446 4.1.3 */
static const uint8_t HRR_RANDOM[32] = {
    0xCF,0x21,0xAD,0x74,0xE5,0x9A,0x61,0x11,0xBE,0x1D,0x8C,0x02,0x1E,0x65,0xB8,0x91,
    0xC2,0xA2,0x11,0x16,0x7A,0xBB,0x8C,0x5E,0x07,0x9E,0x09,0xE2,0xC8,0xA8,0x33,0x9C
};

/* ClientHello (RFC 8446 4.1.2):
 *   version(2) random(32) session_id(1+n) cipher_suites(2+n)
 *   compression(1+n) extensions(2+n)                                      */
static int leer_client_hello(const uint8_t *p, uint32_t len, struct client_hello *ch)
{
    struct lector l = { p, len, 0, 0 };
    memset(ch, 0, sizeof *ch);

    saltar(&l, 2);                 /* legacy_version: siempre 0x0303      */
    saltar(&l, 32);                /* random                              */
    saltar(&l, leer8(&l));         /* session_id                          */
    saltar(&l, leer16(&l));        /* cipher_suites                       */
    saltar(&l, leer8(&l));         /* compression_methods                 */
    if (l.err) return -1;
    if (l.pos == l.len) return 0;  /* sin extensiones: TLS muy antiguo    */

    struct lector exts = sub(&l, leer16(&l));
    while (!exts.err && exts.pos < exts.len) {
        uint16_t tipo = leer16(&exts);
        struct lector e = sub(&exts, leer16(&exts));
        if (exts.err) break;

        if (tipo == 0) {                                   /* server_name */
            struct lector lista = sub(&e, leer16(&e));
            if (leer8(&lista) == 0) {                      /* host_name   */
                uint16_t n = leer16(&lista);
                if (hay(&lista, n) && n < sizeof ch->sni) {
                    memcpy(ch->sni, lista.p + lista.pos, n);
                    ch->sni[n] = '\0';
                }
            }
        } else if (tipo == EXT_SUPPORTED_GROUPS) {
            struct lector lista = sub(&e, leer16(&e));
            while (!lista.err && lista.pos + 2 <= lista.len && ch->n_grupos < MAX_GRUPOS)
                ch->grupos[ch->n_grupos++] = leer16(&lista);
        } else if (tipo == EXT_KEY_SHARE) {
            /* lista de KeyShareEntry { grupo(2), long(2), clave(long) }   */
            struct lector lista = sub(&e, leer16(&e));
            while (!lista.err && lista.pos < lista.len && ch->n_ks < MAX_GRUPOS) {
                uint16_t g = leer16(&lista);
                uint16_t n = leer16(&lista);
                saltar(&lista, n);
                if (lista.err) break;
                ch->ks_grupo[ch->n_ks] = g;
                ch->ks_long[ch->n_ks]  = n;
                ch->n_ks++;
            }
        } else if (tipo == EXT_SUPPORTED_VERSIONS) {
            struct lector lista = sub(&e, leer8(&e));
            while (!lista.err && lista.pos + 2 <= lista.len)
                if (leer16(&lista) == 0x0304) ch->ofrece_tls13 = 1;
        }
    }
    return exts.err ? -1 : 0;
}

/* ServerHello / HelloRetryRequest (mismo formato):
 *   version(2) random(32) session_id(1+n) cipher_suite(2) compression(1)
 *   extensions(2+n)
 * En un HRR, key_share lleva solo el grupo pedido (2 bytes); en un
 * ServerHello lleva una KeyShareEntry {grupo, long, clave}.               */
static int leer_server_hello(const uint8_t *p, uint32_t len, struct server_hello *sh)
{
    struct lector l = { p, len, 0, 0 };
    memset(sh, 0, sizeof *sh);

    sh->version = leer16(&l);
    if (!hay(&l, 32)) return -1;
    sh->es_hrr = memcmp(l.p + l.pos, HRR_RANDOM, 32) == 0;
    saltar(&l, 32);
    saltar(&l, leer8(&l));         /* session_id                          */
    sh->suite = leer16(&l);
    saltar(&l, 1);                 /* compression                         */
    if (l.err) return -1;
    if (l.pos == l.len) return 0;  /* sin extensiones: TLS <= 1.2         */

    struct lector exts = sub(&l, leer16(&l));
    while (!exts.err && exts.pos < exts.len) {
        uint16_t tipo = leer16(&exts);
        struct lector e = sub(&exts, leer16(&exts));
        if (exts.err) break;

        if (tipo == EXT_SUPPORTED_VERSIONS) {
            sh->version = leer16(&e);       /* la version de verdad (1.3) */
        } else if (tipo == EXT_KEY_SHARE) {
            sh->grupo = leer16(&e);
            if (!sh->es_hrr) sh->long_clave = leer16(&e);
        }
    }
    return exts.err ? -1 : 0;
}

/* Suites de TLS 1.2 con intercambio ECDHE (las que llevan una curva con
 * nombre en el ServerKeyExchange). El resto con SKE son DHE de campo finito. */
static int suite_ecdhe(uint16_t s)
{
    return (s >= 0xC006 && s <= 0xC00A) ||     /* ECDHE_ECDSA (TLS 1.0)    */
           (s >= 0xC010 && s <= 0xC014) ||     /* ECDHE_RSA   (TLS 1.0)    */
           (s >= 0xC023 && s <= 0xC024) || (s >= 0xC027 && s <= 0xC028) ||
           (s >= 0xC02B && s <= 0xC02C) || (s >= 0xC02F && s <= 0xC030) ||
           (s >= 0xC035 && s <= 0xC03B) ||     /* ECDHE_PSK                */
           (s >= 0xC048 && s <= 0xC049) || (s >= 0xC04C && s <= 0xC04D) ||
           (s >= 0xC05C && s <= 0xC05D) || (s >= 0xC060 && s <= 0xC061) ||
           (s >= 0xC072 && s <= 0xC073) || (s >= 0xC076 && s <= 0xC077) ||
           (s >= 0xC086 && s <= 0xC087) || (s >= 0xC08A && s <= 0xC08B) ||
           (s >= 0xC0AC && s <= 0xC0AF) ||     /* ECDHE_ECDSA con CCM      */
           s == 0xCCA8 || s == 0xCCA9 || s == 0xCCAC;   /* ChaCha20        */
}

/* ServerKeyExchange de TLS 1.2 con ECDHE (RFC 8422 5.4):
 *   curve_type(1) = 3 (named_curve) + NamedCurve(2) + punto + firma
 * Es el mismo NamedGroup que en supported_groups, asi que sirve la tabla. */
static void leer_server_key_exchange(struct flujo *f, const uint8_t *p, uint32_t len)
{
    if (suite_ecdhe(f->sh.suite) && len >= 3 && p[0] == 3) {
        f->tipo_ske = SKE_CURVA;
        f->grupo_tls12 = (uint16_t)(p[1] << 8 | p[2]);
    } else {
        f->tipo_ske = SKE_DHE;        /* DH de campo finito: sin NamedGroup */
    }
}

/* ======================= BLOQUE 4: clasificacion ======================= */

static int ch_manda_clave_pq(const struct client_hello *ch);

/* Lo SABE hacer si lo anuncia en supported_groups o si manda clave PQ
 * (un cliente que manda la clave sabe hacerlo aunque no lo anuncie).     */
static int ch_tiene_pq(const struct client_hello *ch)
{
    for (int i = 0; i < ch->n_grupos; i++) if (es_pq(ch->grupos[i])) return 1;
    return ch_manda_clave_pq(ch);
}
static int ch_tiene_clasico(const struct client_hello *ch)
{
    for (int i = 0; i < ch->n_grupos; i++)
        if (clase_grupo(ch->grupos[i]) == C_CLASICO) return 1;
    return 0;
}
static int ch_manda_clave_pq(const struct client_hello *ch)    /* lo MANDA */
{
    for (int i = 0; i < ch->n_ks; i++) if (es_pq(ch->ks_grupo[i])) return 1;
    return 0;
}

static const char *texto_version(uint16_t v)
{
    switch (v) {
        case 0x0304: return "TLS 1.3";
        case 0x0303: return "TLS 1.2";
        case 0x0302: return "TLS 1.1";
        case 0x0301: return "TLS 1.0";
        case 0x0300: return "SSL 3.0";
        default:     return "?";
    }
}

/* Aplica la tabla acordada en la tutoria 2:
 *   conexion: segura si se negocio un grupo PQ o hibrido
 *   cliente : segun lo que SABE hacer (supported_groups)
 *   servidor: segun lo que eligio y lo que el cliente le dio a elegir    */
static struct veredicto clasificar(const struct flujo *f)
{
    struct veredicto v = {0};
    const struct client_hello *ch  = &f->ch[0];           /* el primero   */
    const struct client_hello *chu = &f->ch[f->n_ch - 1]; /* el ultimo    */
    int tls13 = f->hay_sh && f->sh.version == 0x0304;

    /* ---- grupo negociado ---- */
    if (tls13 && f->sh.grupo) {
        v.hay_grupo = 1; v.grupo = f->sh.grupo; v.fuente_grupo = "key_share";
    } else if (f->hay_sh && f->tipo_ske == SKE_CURVA) {
        v.hay_grupo = 1; v.grupo = f->grupo_tls12; v.fuente_grupo = "server_key_exchange";
    }
    int pq_negociado = tls13 && es_pq(f->sh.grupo);

    /* ---- conexion ---- */
    int rechazo = !f->hay_sh && (f->hay_alerta || f->cierre_srv);
    /* HRR al que el cliente no siguio (una sonda activa que cierra tras la
     * primera respuesta, o un cliente que no tiene el grupo pedido). La
     * conexion no termina, pero el HRR ya dice que grupo exige el servidor. */
    int solo_hrr = !f->hay_sh && f->hay_hrr;
    if (solo_hrr)          v.conexion = "incompleta";
    else if (rechazo)      v.conexion = "rechazada";
    else if (!f->hay_sh)   v.conexion = "sin_respuesta";
    else if (pq_negociado) v.conexion = "segura";
    else                   v.conexion = "insegura";

    /* ---- cliente: por lo que SABE hacer ---- */
    if (!ch_tiene_pq(ch))          { v.cliente = "inseguro";                v.cliente_motivo = "no_ofrece_pq"; }
    else if (ch_tiene_clasico(ch)) { v.cliente = "potencialmente_inseguro"; v.cliente_motivo = "pq_y_clasico"; }
    else                           { v.cliente = "seguro";                  v.cliente_motivo = "solo_pq"; }

    /* ---- servidor: por lo que eligio y lo que tenia disponible ---- */
    /* BLOQUE 6. Un Alert o un cierre solo dicen algo de PQ si el cliente
     * no le daba otra opcion (solo ofrecia grupos PQ, como la sonda activa
     * de Roberto): entonces el servidor no soporta PQ. Si el cliente
     * tambien ofrecia clasico, el fallo puede deberse a cualquier otra
     * cosa (SNI, version, certificado...) y no se puede concluir nada.   */
    int solo_pq = ch_tiene_pq(ch) && !ch_tiene_clasico(ch);
    if (solo_hrr && es_pq(f->hrr.grupo))     { v.servidor = "fuerza_pq";     v.motivo = M_HRR_PQ; }
    else if (solo_hrr && ch_manda_clave_pq(ch))
                                             { v.servidor = "inseguro";      v.motivo = M_CLAVE_PQ_RECHAZADA; }
    else if (solo_hrr)                       { v.servidor = "indeterminado"; v.motivo = M_CLIENTE_SIN_PQ; }
    else if (rechazo && solo_pq)                  { v.servidor = "inseguro";
                                               v.motivo = f->hay_alerta ? M_RECHAZA_SOLO_PQ : M_CIERRA_SOLO_PQ; }
    else if (rechazo)                        { v.servidor = "indeterminado";
                                               v.motivo = f->hay_alerta ? M_ALERTA : M_CIERRE; }
    else if (!f->hay_sh)                     { v.servidor = "indeterminado"; v.motivo = M_SIN_RESPUESTA; }
    else if (pq_negociado && f->hay_hrr)     { v.servidor = "fuerza_pq";     v.motivo = M_HRR_PQ; }
    else if (pq_negociado)                   { v.servidor = "soporta_pq";    v.motivo = M_ELIGIO_PQ; }
    else if (!tls13 && ch->ofrece_tls13)     { v.servidor = "inseguro";      v.motivo = M_VERSION_SIN_PQ; }
    /* Mira los dos ClientHello: si el primero ya llevaba clave PQ y el
     * servidor pidio un grupo clasico con HRR, la rechazo igualmente.    */
    else if (ch_manda_clave_pq(ch) || ch_manda_clave_pq(chu))
                                             { v.servidor = "inseguro";      v.motivo = M_CLAVE_PQ_RECHAZADA; }
    else if (ch_tiene_pq(ch))                { v.servidor = "indeterminado"; v.motivo = M_PQ_SOLO_ANUNCIADO; }
    else                                     { v.servidor = "indeterminado"; v.motivo = M_CLIENTE_SIN_PQ; }

    /* ---- estado de TLScensus, para poder comparar linea a linea ---- */
    if (!f->hay_sh)                v.pq_status = "unknown";
    else if (pq_negociado)         v.pq_status = "post_quantum";
    else if (ch_manda_clave_pq(ch)) v.pq_status = "offered_not_selected";
    else if (ch_tiene_pq(ch))      v.pq_status = "advertised_only";
    else                           v.pq_status = "classical";
    return v;
}

/* ======================= BLOQUE 6: alertas ============================= */

/* Nombre de una alerta TLS (RFC 8446 6, RFC 5246 7.2) */
static const char *nombre_alerta(uint8_t d)
{
    switch (d) {
        case 0:   return "close_notify";
        case 10:  return "unexpected_message";
        case 20:  return "bad_record_mac";
        case 22:  return "record_overflow";
        case 40:  return "handshake_failure";
        case 42:  return "bad_certificate";
        case 47:  return "illegal_parameter";
        case 50:  return "decode_error";
        case 51:  return "decrypt_error";
        case 70:  return "protocol_version";
        case 71:  return "insufficient_security";
        case 80:  return "internal_error";
        case 86:  return "inappropriate_fallback";
        case 90:  return "user_canceled";
        case 109: return "missing_extension";
        case 110: return "unsupported_extension";
        case 112: return "unrecognized_name";
        case 116: return "certificate_required";
        case 120: return "no_application_protocol";
        default:  return "desconocida";
    }
}

/* ======================= BLOQUE 5: salida JSON ========================= */

/* Cadena JSON. El SNI viene de la red: hay que escapar comillas, barras y
 * cualquier byte de control o no ASCII, o una linea mal formada romperia
 * el procesado posterior (jq, Python...).                                 */
static void j_str(const char *s)
{
    fputc('"', salida);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') fprintf(salida, "\\%c", *p);
        else if (*p < 0x20 || *p >= 0x7F) fprintf(salida, "\\u%04x", *p);
        else fputc(*p, salida);
    }
    fputc('"', salida);
}

/* Marca de tiempo ISO 8601 en UTC, con microsegundos: 2026-11-04T00:00:00.000800Z */
static void j_tiempo(struct timeval tv)
{
    struct tm tm;
    time_t t = tv.tv_sec;
    gmtime_r(&t, &tm);
    char b[32];
    strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%S", &tm);
    fprintf(salida, "\"%s.%06ldZ\"", b, (long)tv.tv_usec);
}

static void j_ip(int ipv, const uint8_t *a)
{
    char b[INET6_ADDRSTRLEN];
    ip_str(ipv, a, b, sizeof b);
    fprintf(salida, "\"%s\"", b);
}

/* Lista de nombres de grupo (sin GREASE, como TLScensus) */
static void j_grupos(const uint16_t *g, int n)
{
    char tmp[24];
    int primero = 1;
    fputc('[', salida);
    for (int i = 0; i < n; i++) {
        if (es_grease(g[i])) continue;
        if (!primero) fputc(',', salida);
        j_str(nombre_grupo(g[i], tmp, sizeof tmp));
        primero = 0;
    }
    fputc(']', salida);
}

/* key_share del cliente con longitudes: [{"group":..,"length":..,"length_ok":..}] */
static void j_key_shares(const struct client_hello *ch)
{
    char tmp[24];
    int primero = 1;
    fputc('[', salida);
    for (int i = 0; i < ch->n_ks; i++) {
        if (es_grease(ch->ks_grupo[i])) continue;
        const struct grupo *g = buscar_grupo(ch->ks_grupo[i]);
        if (!primero) fputc(',', salida);
        fprintf(salida, "{\"group\":");
        j_str(nombre_grupo(ch->ks_grupo[i], tmp, sizeof tmp));
        fprintf(salida, ",\"class\":\"%s\",\"length\":%u,\"length_ok\":%s}",
                texto_de_clase(clase_grupo(ch->ks_grupo[i])), ch->ks_long[i],
                (g && g->long_cliente) ? (g->long_cliente == ch->ks_long[i] ? "true" : "false") : "null");
        primero = 0;
    }
    fputc(']', salida);
}

static void j_conexion(const struct flujo *f, const struct veredicto *v,
                       const uint8_t *ipc, uint16_t pc, const uint8_t *ips, uint16_t ps)
{
    const struct client_hello *ch = &f->ch[0];
    char tmp[24];

    /* Campos con el mismo nombre y significado que en TLScensus */
    fprintf(salida, "{\"type\":\"connection\",\"first_seen\":");
    j_tiempo(f->t_primero);
    fprintf(salida, ",\"last_seen\":");
    j_tiempo(f->t_ultimo);
    fprintf(salida, ",\"transport\":\"%s\",\"ip_version\":%u,\"client_ip\":",
            f->quic ? "quic" : "tcp", f->ipv);
    j_ip(f->ipv, ipc);
    fprintf(salida, ",\"client_port\":%u,\"server_ip\":", pc);
    j_ip(f->ipv, ips);
    fprintf(salida, ",\"server_port\":%u,\"service\":", ps);
    if (nombre_servicio(ps)) fprintf(salida, "\"%s\"", nombre_servicio(ps)); else fprintf(salida, "null");
    fprintf(salida, ",\"starttls\":");                      /* BLOQUE 8 */
    if (f->st_proto) fprintf(salida, "\"%s\"", NOMBRE_ST[f->st_proto]); else fprintf(salida, "null");
    fprintf(salida, ",\"server_name\":");
    if (ch->sni[0]) j_str(ch->sni); else fprintf(salida, "null");
    fprintf(salida, ",\"version_offered\":\"%s\"", ch->ofrece_tls13 ? "TLS 1.3" : "TLS 1.2");
    if (f->hay_sh) fprintf(salida, ",\"version\":\"%s\"", texto_version(f->sh.version));
    else           fprintf(salida, ",\"version\":null");
    if (v->hay_grupo) {
        fprintf(salida, ",\"group\":");
        j_str(nombre_grupo(v->grupo, tmp, sizeof tmp));
        fprintf(salida, ",\"group_id\":\"0x%04X\",\"group_class\":\"%s\",\"group_source\":\"%s\"",
                v->grupo, texto_de_clase(clase_grupo(v->grupo)), v->fuente_grupo);
    } else {
        fprintf(salida, ",\"group\":null");
    }
    fprintf(salida, ",\"key_share_groups\":");
    j_grupos(ch->ks_grupo, ch->n_ks);
    fprintf(salida, ",\"supported_groups\":");
    j_grupos(ch->grupos, ch->n_grupos);
    fprintf(salida, ",\"pq_status\":\"%s\"", v->pq_status);

    /* Campos propios del TFG */
    fprintf(salida, ",\"key_shares\":");
    j_key_shares(ch);
    if (f->hay_sh && f->sh.version == 0x0304 && f->sh.grupo) {
        const struct grupo *g = buscar_grupo(f->sh.grupo);
        fprintf(salida, ",\"server_key_share_length\":%u,\"server_key_share_length_ok\":%s",
                f->sh.long_clave,
                (g && g->long_servidor) ? (g->long_servidor == f->sh.long_clave ? "true" : "false") : "null");
    }
    if (f->hay_alerta)
        fprintf(salida, ",\"server_alert\":{\"level\":\"%s\",\"code\":%u,\"description\":\"%s\"}",
                f->alerta_nivel == 2 ? "fatal" : "warning", f->alerta_desc, nombre_alerta(f->alerta_desc));
    else
        fprintf(salida, ",\"server_alert\":null");
    fprintf(salida, ",\"server_close\":%s",
            f->cierre_srv == 'F' ? "\"fin\"" : f->cierre_srv == 'R' ? "\"rst\"" : "null");
    fprintf(salida, ",\"hrr\":%s", f->hay_hrr ? "true" : "false");
    if (f->hay_hrr) {
        fprintf(salida, ",\"hrr_group\":");
        j_str(nombre_grupo(f->hrr.grupo, tmp, sizeof tmp));
        if (f->n_ch > 1) {
            fprintf(salida, ",\"key_share_groups_retry\":");
            j_grupos(f->ch[1].ks_grupo, f->ch[1].n_ks);
        }
    }
    fprintf(salida, ",\"connection_status\":\"%s\",\"client_status\":\"%s\",\"client_reason\":\"%s\""
                    ",\"server_status\":\"%s\",\"server_reason\":\"%s\"}\n",
            v->conexion, v->cliente, v->cliente_motivo, v->servidor, MOTIVO_CODIGO[v->motivo]);
}

/* ======================= BLOQUE 4: informe en texto ==================== */

static void imprimir_grupos(const char *titulo, const uint16_t *g, int n)
{
    char tmp[24];
    fprintf(salida, "    %-22s", titulo);
    int primero = 1;
    for (int i = 0; i < n; i++) {
        if (es_grease(g[i])) continue;                 /* no aporta nada  */
        fprintf(salida, "%s%s (%s)", primero ? "" : ", ",
                nombre_grupo(g[i], tmp, sizeof tmp), texto_de_clase(clase_grupo(g[i])));
        primero = 0;
    }
    fprintf(salida, "%s\n", primero ? "(ninguno)" : "");
}

static void imprimir_key_share(const char *titulo, const struct client_hello *ch)
{
    char tmp[24];
    fprintf(salida, "    %-22s", titulo);
    int primero = 1;
    for (int i = 0; i < ch->n_ks; i++) {
        if (es_grease(ch->ks_grupo[i])) continue;
        const struct grupo *g = buscar_grupo(ch->ks_grupo[i]);
        fprintf(salida, "%s%s %u B", primero ? "" : ", ",
                nombre_grupo(ch->ks_grupo[i], tmp, sizeof tmp), ch->ks_long[i]);
        if (g && g->long_cliente)
            fprintf(salida, g->long_cliente == ch->ks_long[i] ? " (ok)" : " (ESPERADO %u)", g->long_cliente);
        primero = 0;
    }
    fprintf(salida, "%s\n", primero ? "(ninguna)" : "");
}

static void texto_conexion(const struct flujo *f, const struct veredicto *v,
                           const uint8_t *ipc, uint16_t pc, const uint8_t *ips, uint16_t ps)
{
    char sc[INET6_ADDRSTRLEN], ss[INET6_ADDRSTRLEN], tmp[24];
    ip_str(f->ipv, ipc, sc, sizeof sc);
    ip_str(f->ipv, ips, ss, sizeof ss);
    const struct client_hello *ch = &f->ch[0];

    if (f->ipv == 6) fprintf(salida, "\n  Conexion [%s]:%u -> [%s]:%u   SNI=%s\n", sc, pc, ss, ps, ch->sni[0] ? ch->sni : "-");
    else             fprintf(salida, "\n  Conexion %s:%u -> %s:%u   SNI=%s\n", sc, pc, ss, ps, ch->sni[0] ? ch->sni : "-");
    imprimir_grupos("Cliente sabe:", ch->grupos, ch->n_grupos);
    imprimir_key_share("Cliente manda:", ch);
    if (f->hay_hrr) {
        fprintf(salida, "    %-22s%s\n", "Servidor pide (HRR):", nombre_grupo(f->hrr.grupo, tmp, sizeof tmp));
        if (f->n_ch > 1) imprimir_key_share("Cliente manda (2o):", &f->ch[1]);
    }
    if (f->hay_sh) {
        fprintf(salida, "    %-22s%s", "Servidor elige:", texto_version(f->sh.version));
        if (v->hay_grupo) {
            fprintf(salida, ", %s (%s)", nombre_grupo(v->grupo, tmp, sizeof tmp),
                    texto_de_clase(clase_grupo(v->grupo)));
            if (f->sh.version == 0x0304) {
                const struct grupo *g = buscar_grupo(v->grupo);
                fprintf(salida, " %u B", f->sh.long_clave);
                if (g && g->long_servidor)
                    fprintf(salida, g->long_servidor == f->sh.long_clave ? " (ok)" : " (ESPERADO %u)", g->long_servidor);
            } else {
                fprintf(salida, " [ServerKeyExchange]");
            }
        } else if (f->tipo_ske == SKE_DHE) {
            fprintf(salida, ", DHE de campo finito");
        } else if (f->tipo_ske == SKE_SIN) {
            fprintf(salida, ", sin ServerKeyExchange (intercambio RSA)");
        }
        fprintf(salida, "\n");
    }
    if (f->hay_alerta)
        fprintf(salida, "    %-22sAlert %s %u (%s)\n", "Servidor responde:",
                f->alerta_nivel == 2 ? "fatal" : "warning", f->alerta_desc, nombre_alerta(f->alerta_desc));
    else if (f->cierre_srv)
        fprintf(salida, "    %-22scierra la conexion con %s\n", "Servidor responde:",
                f->cierre_srv == 'R' ? "RST" : "FIN");
    fprintf(salida, "    => CONEXION: %s\n", v->conexion);
    fprintf(salida, "    => CLIENTE:  %s (%s)\n", v->cliente, v->cliente_motivo);
    fprintf(salida, "    => SERVIDOR: %s (%s)\n", v->servidor, MOTIVO_TEXTO[v->motivo]);
}

/* ======================= BLOQUE 5: estado por servidor ================= */

static struct servidor *buscar_servidor(uint8_t ipv, const uint8_t *ip, uint16_t p)
{
    uint32_t h = fnv(fnv(fnv(2166136261u, &ipv, 1), ip, 16), &p, 2) % N_CUBETAS;
    for (struct servidor *s = tabla_srv[h]; s; s = s->sig)
        if (s->ipv == ipv && s->puerto == p && !memcmp(s->ip, ip, 16)) return s;

    struct servidor *s = calloc(1, sizeof *s);
    if (!s) { est.sin_memoria++; return NULL; }
    s->ipv = ipv; memcpy(s->ip, ip, 16); s->puerto = p;
    s->t_primero = t_paquete;
    s->sig = tabla_srv[h];
    tabla_srv[h] = s;
    est.servidores++;
    return s;
}

static void acumular_servidor(const struct flujo *f, const struct veredicto *v,
                              const uint8_t *ips, uint16_t ps)
{
    struct servidor *s = buscar_servidor(f->ipv, ips, ps);
    if (!s) return;
    s->conexiones++;
    s->motivo[v->motivo]++;
    s->t_ultimo = f->t_ultimo;

    const char *sni = f->ch[0].sni;
    if (sni[0]) {
        int i;
        for (i = 0; i < s->n_nombres; i++) if (!strcmp(s->nombres[i], sni)) break;
        if (i == s->n_nombres && s->n_nombres < MAX_NOMBRES_SRV)
            snprintf(s->nombres[s->n_nombres++], sizeof s->nombres[0], "%s", sni);
    }
    if (v->hay_grupo) {
        int i;
        for (i = 0; i < s->n_grupos; i++) if (s->grupo[i] == v->grupo) break;
        if (i == s->n_grupos && s->n_grupos < MAX_GRUPOS_SRV) { s->grupo[i] = v->grupo; s->n_grupos++; }
        if (i < s->n_grupos) s->veces[i]++;
    }
}

/* Decision sobre el servidor con todas sus conexiones (tabla de la tutoria 2):
 *   inseguro                : alguna vez tuvo PQ a mano y eligio clasico (o
 *                             una version sin PQ)
 *   potencialmente_inseguro : se le ha visto elegir PQ y tambien aceptar
 *                             clasico de clientes que no le dieron la clave
 *   seguro                  : solo se le ha visto negociar PQ
 *   indeterminado           : nunca se le ofrecio PQ de forma que pudiera
 *                             elegirlo, o no se vio su respuesta           */
static const char *estado_servidor(const struct servidor *s, const char **motivo)
{
    uint32_t pq       = s->motivo[M_ELIGIO_PQ] + s->motivo[M_HRR_PQ];
    uint32_t rechazo  = s->motivo[M_CLAVE_PQ_RECHAZADA] + s->motivo[M_VERSION_SIN_PQ];
    uint32_t no_pq    = s->motivo[M_RECHAZA_SOLO_PQ] + s->motivo[M_CIERRA_SOLO_PQ];
    uint32_t clasico  = s->motivo[M_PQ_SOLO_ANUNCIADO] + s->motivo[M_CLIENTE_SIN_PQ];

    if (rechazo) { *motivo = "ha elegido clasico teniendo la opcion PQ"; return "inseguro"; }
    if (pq && clasico) { *motivo = "elige PQ, pero tambien acepta clasico"; return "potencialmente_inseguro"; }
    /* Negocia PQ con unos grupos y rechaza a un cliente que solo ofrece
     * otros (p. ej. acepta X25519MLKEM768 pero no SecP256r1MLKEM768): sigue
     * soportando PQ; solo no implementa todos los grupos.                  */
    if (pq && no_pq) { *motivo = "negocia PQ, aunque no acepta todos los grupos PQ"; return "seguro"; }
    if (pq) { *motivo = "solo se le ha visto negociar PQ"; return "seguro"; }
    if (no_pq) { *motivo = "rechaza a los clientes que solo ofrecen PQ"; return "inseguro"; }
    if (clasico) { *motivo = "ningun cliente le ha dado la clave PQ"; return "indeterminado"; }
    if (s->motivo[M_ALERTA] + s->motivo[M_CIERRE]) {
        *motivo = "rechaza el handshake por una causa que no se puede atribuir a PQ"; return "indeterminado";
    }
    *motivo = "no se ha visto ninguna respuesta"; return "indeterminado";
}

static void emitir_servidores(void)
{
    char tmp[24], ip[INET6_ADDRSTRLEN];
    if (modo_texto) fprintf(salida, "\n--- Servidores ----------------------------------------\n");

    for (int h = 0; h < N_CUBETAS; h++) {
        for (struct servidor *s = tabla_srv[h]; s; s = s->sig) {
            const char *motivo, *estado = estado_servidor(s, &motivo);
            resumen_servidor(estado);           /* BLOQUE 10 */
            if (modo_texto) {
                ip_str(s->ipv, s->ip, ip, sizeof ip);
                fprintf(salida, "  %s%s%s:%u  %s  (%" PRIu32 " conexiones: %s)\n",
                        s->ipv == 6 ? "[" : "", ip, s->ipv == 6 ? "]" : "", s->puerto,
                        s->n_nombres ? s->nombres[0] : "-", s->conexiones, motivo);
                fprintf(salida, "    => %s\n", estado);
                continue;
            }
            fprintf(salida, "{\"type\":\"server\",\"first_seen\":");
            j_tiempo(s->t_primero);
            fprintf(salida, ",\"last_seen\":");
            j_tiempo(s->t_ultimo);
            fprintf(salida, ",\"ip_version\":%u,\"server_ip\":", s->ipv);
            j_ip(s->ipv, s->ip);
            fprintf(salida, ",\"server_port\":%u,\"server_names\":[", s->puerto);
            for (int i = 0; i < s->n_nombres; i++) {
                if (i) fputc(',', salida);
                j_str(s->nombres[i]);
            }
            fprintf(salida, "],\"connections\":%" PRIu32 ",\"groups_selected\":{", s->conexiones);
            for (int i = 0; i < s->n_grupos; i++) {
                if (i) fputc(',', salida);
                j_str(nombre_grupo(s->grupo[i], tmp, sizeof tmp));
                fprintf(salida, ":%" PRIu32, s->veces[i]);
            }
            fprintf(salida, "},\"reasons\":{");
            int primero = 1;
            for (int m = 0; m < N_MOTIVOS; m++) {
                if (!s->motivo[m]) continue;
                fprintf(salida, "%s\"%s\":%" PRIu32, primero ? "" : ",", MOTIVO_CODIGO[m], s->motivo[m]);
                primero = 0;
            }
            fprintf(salida, "},\"server_status\":\"%s\",\"server_status_detail\":", estado);
            j_str(motivo);
            fprintf(salida, "}\n");
        }
    }
}

static void liberar_servidores(void)
{
    for (int h = 0; h < N_CUBETAS; h++) {
        struct servidor *s = tabla_srv[h];
        while (s) { struct servidor *sig = s->sig; free(s); s = sig; }
        tabla_srv[h] = NULL;
    }
}

/* ============ BLOQUE 10: resumen final al estilo de TLScensus ===========
 * Contadores de cada caso que se imprimen al acabar, cada uno con lo que
 * significa. Los porcentajes llevan siempre su base al lado: no es lo mismo
 * "de todas las conexiones" que "de las que tuvieron ServerHello" (sin
 * respuesta del servidor no se sabe que se habria negociado).            */
enum { P_TLS = 0, P_STARTTLS, P_QUIC, N_PROTO };
static const char *NOMBRE_PROTO[N_PROTO] = { "TLS sobre TCP", "STARTTLS", "QUIC" };

/* Los mismos cinco estados que TLScensus (campo pq_status del JSON) */
enum { E_PQ = 0, E_OFRECIDO, E_ANUNCIADO, E_CLASICO, E_DESCONOCIDO, N_ESTADOS };
static const char *CODIGO_ESTADO[N_ESTADOS] = {
    "post_quantum", "offered_not_selected", "advertised_only", "classical", "unknown"
};
static const char *TEXTO_ESTADO[N_ESTADOS] = {
    "se negocio un grupo PQ o hibrido",
    "el cliente mando clave PQ y el servidor eligio clasico",
    "el cliente solo anuncio PQ (sin clave) y se negocio clasico",
    "el cliente no ofrecia PQ: clasico",
    "sin ServerHello: no se sabe que se negocio"
};

/* Estado final de cada servidor (tras juntar todas sus conexiones) */
enum { S_SEGURO = 0, S_POTENCIAL, S_INSEGURO, S_INDETERMINADO, N_ESTADOS_SRV };

#define MAX_RES 64              /* grupos / parejas distintas que se cuentan */

static struct {
    uint64_t estado[N_ESTADOS];
    uint64_t proto[N_PROTO], proto_sh[N_PROTO], proto_pq[N_PROTO];
    uint64_t v13, v12, v_antigua;               /* version negociada          */
    struct { uint16_t id; uint64_t n; } grupo[MAX_RES];
    int      n_grupo;
    uint64_t sin_grupo;                         /* TLS 1.2 con RSA: sin grupo */
    struct { uint16_t de, a; int8_t hrr; uint64_t n; } rechazo[MAX_RES];
    int      n_rechazo;
    uint64_t srv[N_ESTADOS_SRV];                /* servidores distintos       */
} res;

static void resumen_sumar(const struct flujo *f, const struct veredicto *v)
{
    int e = E_DESCONOCIDO;
    for (int i = 0; i < N_ESTADOS; i++) if (!strcmp(v->pq_status, CODIGO_ESTADO[i])) e = i;
    res.estado[e]++;

    int p = f->quic ? P_QUIC : f->st_proto ? P_STARTTLS : P_TLS;
    res.proto[p]++;
    if (!f->hay_sh) return;                     /* el resto necesita ServerHello */
    res.proto_sh[p]++;
    if (e == E_PQ) res.proto_pq[p]++;

    if (f->sh.version == 0x0304) res.v13++;
    else if (f->sh.version == 0x0303) res.v12++;
    else res.v_antigua++;

    if (v->hay_grupo) {
        int i;
        for (i = 0; i < res.n_grupo; i++) if (res.grupo[i].id == v->grupo) break;
        if (i == res.n_grupo && res.n_grupo < MAX_RES) res.grupo[res.n_grupo++].id = v->grupo;
        if (i < res.n_grupo) res.grupo[i].n++;
    } else res.sin_grupo++;

    /* Oferta PQ rechazada: que clave PQ mando el cliente y que eligio el servidor */
    if (e == E_OFRECIDO) {
        uint16_t de = 0;
        for (int k = 0; k < f->ch[0].n_ks && !de; k++)
            if (es_pq(f->ch[0].ks_grupo[k])) de = f->ch[0].ks_grupo[k];
        uint16_t a = v->hay_grupo ? v->grupo : 0;
        int i;
        for (i = 0; i < res.n_rechazo; i++)
            if (res.rechazo[i].de == de && res.rechazo[i].a == a && res.rechazo[i].hrr == f->hay_hrr) break;
        if (i == res.n_rechazo && res.n_rechazo < MAX_RES) {
            res.rechazo[i].de = de; res.rechazo[i].a = a; res.rechazo[i].hrr = (int8_t)f->hay_hrr;
            res.n_rechazo++;
        }
        if (i < res.n_rechazo) res.rechazo[i].n++;
    }
}

static void resumen_servidor(const char *estado)
{
    if (!strcmp(estado, "seguro")) res.srv[S_SEGURO]++;
    else if (!strcmp(estado, "potencialmente_inseguro")) res.srv[S_POTENCIAL]++;
    else if (!strcmp(estado, "inseguro")) res.srv[S_INSEGURO]++;
    else res.srv[S_INDETERMINADO]++;
}

/* "  12   37.5 %" ; sin base, solo el numero */
static void cifra(FILE *o, uint64_t n, uint64_t base)
{
    if (base) fprintf(o, "%7" PRIu64 "  %5.1f %%", n, 100.0 * n / base);
    else      fprintf(o, "%7" PRIu64 "         ", n);
}

static void imprimir_resumen_pq(void)
{
    FILE *o = info;
    char tmp[24], tmp2[24];
    uint64_t con_sh = est.conexiones - res.estado[E_DESCONOCIDO];

    fprintf(o, "\n=== Resumen PQ (al estilo de TLScensus) ===============================\n");
    fprintf(o, "Handshakes TLS ....... %" PRIu64 "  (%" PRIu64 " con respuesta del servidor)\n",
            est.conexiones, con_sh);
    if (con_sh)
        fprintf(o, "Preparacion PQ ....... %.1f %% de las negociaciones vistas usaron un grupo PQ o hibrido\n"
                   "                       (base: las %" PRIu64 " conexiones con ServerHello)\n",
                100.0 * res.estado[E_PQ] / con_sh, con_sh);

    fprintf(o, "\nESTADO PQ DE LAS CONEXIONES (los de TLScensus; %% sobre las que tienen ServerHello)\n");
    for (int e = 0; e < N_ESTADOS; e++) {
        fprintf(o, "  %-22s", CODIGO_ESTADO[e]);
        cifra(o, res.estado[e], e == E_DESCONOCIDO ? 0 : con_sh);
        fprintf(o, "  %s\n", TEXTO_ESTADO[e]);
    }

    fprintf(o, "\nCONEXIONES (clasificacion de la sonda; %% sobre todas)\n");
    const struct { const char *n; uint64_t v; const char *t; } con[] = {
        { "segura",        est.con_segura,        "se negocio PQ o hibrido" },
        { "insegura",      est.con_insegura,      "se negocio un grupo clasico (o TLS <= 1.2)" },
        { "rechazada",     est.con_rechazada,     "el servidor mando un Alert o cerro tras el ClientHello" },
        { "incompleta",    est.con_incompleta,    "solo HelloRetryRequest: el cliente no siguio" },
        { "sin_respuesta", est.con_sin_respuesta, "no se vio la respuesta del servidor" },
    };
    for (size_t i = 0; i < sizeof con / sizeof con[0]; i++) {
        fprintf(o, "  %-22s", con[i].n);
        cifra(o, con[i].v, est.conexiones);
        fprintf(o, "  %s\n", con[i].t);
    }

    fprintf(o, "\nPOR PROTOCOLO            conexiones   con ServerHello   PQ (sobre las de ServerHello)\n");
    for (int p = 0; p < N_PROTO; p++) {
        if (!res.proto[p]) continue;
        fprintf(o, "  %-22s%8" PRIu64 "%14" PRIu64 "%13" PRIu64, NOMBRE_PROTO[p],
                res.proto[p], res.proto_sh[p], res.proto_pq[p]);
        if (res.proto_sh[p]) fprintf(o, "  (%.1f %%)", 100.0 * res.proto_pq[p] / res.proto_sh[p]);
        fputc('\n', o);
    }

    if (con_sh) {
        fprintf(o, "\nVERSION NEGOCIADA (%% sobre las que tienen ServerHello)\n");
        fprintf(o, "  %-22s", "TLS 1.3"); cifra(o, res.v13, con_sh);
        fprintf(o, "  la unica con grupos PQ\n");
        fprintf(o, "  %-22s", "TLS 1.2"); cifra(o, res.v12, con_sh);
        fprintf(o, "  sin PQ posible\n");
        if (res.v_antigua) {
            fprintf(o, "  %-22s", "TLS 1.1 o anterior"); cifra(o, res.v_antigua, con_sh);
            fprintf(o, "  obsoleta (RFC 8996)\n");
        }

        /* Grupos de mas a menos usados (insercion: son pocos) */
        for (int i = 1; i < res.n_grupo; i++)
            for (int j = i; j > 0 && res.grupo[j].n > res.grupo[j - 1].n; j--) {
                __typeof__(res.grupo[0]) t = res.grupo[j];
                res.grupo[j] = res.grupo[j - 1]; res.grupo[j - 1] = t;
            }
        fprintf(o, "\nGRUPOS NEGOCIADOS (%% sobre las que tienen ServerHello)\n");
        for (int i = 0; i < res.n_grupo; i++) {
            fprintf(o, "  %-22s", nombre_grupo(res.grupo[i].id, tmp, sizeof tmp));
            cifra(o, res.grupo[i].n, con_sh);
            fprintf(o, "  %s\n", texto_de_clase(clase_grupo(res.grupo[i].id)));
        }
        if (res.sin_grupo) {
            fprintf(o, "  %-22s", "(ninguno)"); cifra(o, res.sin_grupo, con_sh);
            fprintf(o, "  TLS 1.2 con intercambio RSA o DHE: clasico\n");
        }
    }

    if (res.n_rechazo) {
        fprintf(o, "\nOFERTAS PQ RECHAZADAS POR EL SERVIDOR (%" PRIu64 ")\n", res.estado[E_OFRECIDO]);
        for (int i = 0; i < res.n_rechazo; i++)
            fprintf(o, "  %s -> %s%s  x%" PRIu64 "\n",
                    res.rechazo[i].de ? nombre_grupo(res.rechazo[i].de, tmp, sizeof tmp) : "?",
                    res.rechazo[i].a ? nombre_grupo(res.rechazo[i].a, tmp2, sizeof tmp2) : "sin grupo (TLS 1.2)",
                    res.rechazo[i].hrr ? "  (con HelloRetryRequest)" : "", res.rechazo[i].n);
    }

    fprintf(o, "\nCLIENTES (por conexion; %% sobre todas)\n");
    fprintf(o, "  %-22s", "seguro"); cifra(o, est.cli_seguro, est.conexiones);
    fprintf(o, "  solo ofrece grupos PQ\n");
    fprintf(o, "  %-22s", "potencialm. inseguro"); cifra(o, est.cli_potencial, est.conexiones);
    fprintf(o, "  ofrece PQ, pero tambien acepta clasico\n");
    fprintf(o, "  %-22s", "inseguro"); cifra(o, est.cli_inseguro, est.conexiones);
    fprintf(o, "  no ofrece PQ\n");

    fprintf(o, "\nSERVIDORES (%" PRIu64 " distintos, IP + puerto, juntando todas sus conexiones)\n", est.servidores);
    const char *ns[N_ESTADOS_SRV] = { "seguro", "potencialm. inseguro", "inseguro", "indeterminado" };
    const char *ts[N_ESTADOS_SRV] = {
        "solo se le ha visto negociar PQ",
        "elige PQ, pero tambien acepta clasico",
        "eligio clasico teniendo PQ a mano, o rechaza a quien solo ofrece PQ",
        "nadie le ofrecio PQ de forma que pudiera elegirlo, o no respondio"
    };
    for (int s = 0; s < N_ESTADOS_SRV; s++) {
        fprintf(o, "  %-22s", ns[s]); cifra(o, res.srv[s], est.servidores);
        fprintf(o, "  %s\n", ts[s]);
    }
    fprintf(o, "  (por conexion: soporta PQ %" PRIu64 " | fuerza PQ con HRR %" PRIu64
            " | inseguro %" PRIu64 " | indeterminado %" PRIu64 ")\n",
            est.srv_soporta_pq, est.srv_fuerza_pq, est.srv_inseguro, est.srv_indeterminado);
    fprintf(o, "=======================================================================\n");
}

/* ======================= informe de una conexion ======================= */

static void informe(struct flujo *f)
{
    if (f->n_ch == 0) return;                  /* no vimos el ClientHello */
    est.conexiones++;

    int dc = f->dir_cliente;
    const uint8_t *ipc = dc == 0 ? f->ip_a : f->ip_b, *ips = dc == 0 ? f->ip_b : f->ip_a;
    uint16_t pc = dc == 0 ? f->puerto_a : f->puerto_b,
             ps = dc == 0 ? f->puerto_b : f->puerto_a;

    /* TLS 1.2 que termina sin ServerKeyExchange: intercambio RSA */
    if (f->hay_sh && f->sh.version != 0x0304 && f->tipo_ske == SKE_NADA && !f->esperando_ske)
        f->tipo_ske = SKE_SIN;

    struct veredicto v = clasificar(f);

    /* Avisos de longitud (implementacion rara o trafico manipulado) */
    for (int i = 0; i < f->ch[0].n_ks; i++) {
        const struct grupo *g = buscar_grupo(f->ch[0].ks_grupo[i]);
        if (g && g->long_cliente && g->long_cliente != f->ch[0].ks_long[i]) est.long_incorrecta++;
    }

    if (!strcmp(v.conexion, "segura")) est.con_segura++;
    else if (!strcmp(v.conexion, "insegura")) est.con_insegura++;
    else if (!strcmp(v.conexion, "rechazada")) est.con_rechazada++;
    else if (!strcmp(v.conexion, "incompleta")) est.con_incompleta++;
    else est.con_sin_respuesta++;
    if (!strcmp(v.cliente, "inseguro")) est.cli_inseguro++;
    else if (!strcmp(v.cliente, "seguro")) est.cli_seguro++;
    else est.cli_potencial++;
    if (!strcmp(v.servidor, "inseguro")) est.srv_inseguro++;
    else if (!strcmp(v.servidor, "fuerza_pq")) est.srv_fuerza_pq++;
    else if (!strcmp(v.servidor, "soporta_pq")) est.srv_soporta_pq++;
    else est.srv_indeterminado++;
    resumen_sumar(f, &v);                       /* BLOQUE 10 */

    if (modo_texto) texto_conexion(f, &v, ipc, pc, ips, ps);
    else            j_conexion(f, &v, ipc, pc, ips, ps);
    acumular_servidor(f, &v, ips, ps);
}

static void terminar(struct flujo *f)
{
    informe(f);
    f->terminado = 1;
}

/* No se puede seguir leyendo un sentido. Si el servidor estaba a mitad de
 * un handshake TLS 1.2, se informa con lo que haya.                       */
static void parar_sentido(struct flujo *f, int d)
{
    f->dir[d].fin = 1;
    if (f->esperando_ske && d != f->dir_cliente) {
        f->esperando_ske = 0;
        terminar(f);
    }
}

/* Un mensaje de handshake completo (cuerpo sin la cabecera de 4 bytes) */
static void procesar_mensaje(struct flujo *f, int d, uint8_t tipo,
                             const uint8_t *cuerpo, uint32_t mlen)
{
    if (tipo == TLS_HS_CLIENT_HELLO) {
        if (f->dir_cliente < 0) f->dir_cliente = d;
        if (d != f->dir_cliente) { parar_sentido(f, d); return; }
        if (f->n_ch < 2) {
            if (leer_client_hello(cuerpo, mlen, &f->ch[f->n_ch]) == 0) f->n_ch++;
            else { est.tls_malformados++; parar_sentido(f, d); }
        }
        return;
    }
    if (d == f->dir_cliente) { parar_sentido(f, d); return; }  /* otro mensaje del cliente */

    if (tipo == TLS_HS_SERVER_HELLO && !f->hay_sh) {
        struct server_hello sh;
        if (leer_server_hello(cuerpo, mlen, &sh) != 0) { est.tls_malformados++; parar_sentido(f, d); return; }
        if (sh.es_hrr) {
            f->hrr = sh; f->hay_hrr = 1;   /* el cliente mandara otro ClientHello */
        } else {
            f->sh = sh; f->hay_sh = 1;
            if (sh.version == 0x0304) terminar(f);     /* ya lo tenemos todo */
            else f->esperando_ske = 1;     /* TLS <= 1.2: el grupo va despues */
        }
    } else if (f->esperando_ske && tipo == TLS_HS_SERVER_KEY_EXCHANGE) {
        leer_server_key_exchange(f, cuerpo, mlen);
        f->esperando_ske = 0;
        terminar(f);
    } else if (f->esperando_ske && tipo == TLS_HS_SERVER_HELLO_DONE) {
        f->tipo_ske = SKE_SIN;             /* no hubo SKE: intercambio RSA */
        f->esperando_ske = 0;
        terminar(f);
    } else if (!f->esperando_ske) {
        parar_sentido(f, d);               /* otro mensaje: ya no nos interesa */
    }
    /* esperando_ske y otro mensaje (Certificate...): seguir leyendo */
}

/* Procesa un registro TLS completo de un sentido. Un registro puede llevar
 * varios mensajes de handshake seguidos (en TLS 1.2 es habitual
 * ServerHello + Certificate + ServerKeyExchange + ServerHelloDone).       */
static void procesar_registro(struct flujo *f, int d, const uint8_t *r, uint32_t n)
{
    if (r[0] == TLS_CCS) return;               /* ChangeCipherSpec: saltar */
    /* BLOQUE 6: Alert del servidor en lugar de ServerHello. Va en claro
     * porque todavia no hay claves: nivel (1 byte) + descripcion (1 byte). */
    if (r[0] == TLS_ALERT && f->dir_cliente >= 0 && d != f->dir_cliente &&
        f->n_ch > 0 && !f->hay_sh) {
        if (n >= TLS_REC_HLEN + 2) {
            f->hay_alerta   = 1;
            f->alerta_nivel = r[TLS_REC_HLEN];
            f->alerta_desc  = r[TLS_REC_HLEN + 1];
            est.alertas++;
            terminar(f);
        } else {
            parar_sentido(f, d);
        }
        return;
    }
    if (r[0] != TLS_HANDSHAKE) { parar_sentido(f, d); return; }   /* cifrado */

    uint32_t pos = TLS_REC_HLEN;
    while (pos < n && !f->terminado && !f->dir[d].fin) {
        /* Cabecera del mensaje de handshake: tipo (1) + longitud (3) */
        if (n - pos < TLS_HS_HLEN) { est.hs_partidos++; parar_sentido(f, d); return; }
        const uint8_t *m = r + pos;
        uint32_t mlen = (uint32_t)m[1] << 16 | (uint32_t)m[2] << 8 | m[3];
        /* El mensaje sigue en el registro siguiente (p. ej. un certificado
         * de mas de 16 KB). No lo reconstruimos: no nos hace falta.       */
        if (mlen > n - pos - TLS_HS_HLEN) { est.hs_partidos++; parar_sentido(f, d); return; }
        procesar_mensaje(f, d, m[0], m + TLS_HS_HLEN, mlen);
        pos += TLS_HS_HLEN + mlen;
    }
}


static void manejar_senal(int s)
{
    (void)s;
    if (descr) pcap_breakloop(descr);
}

/* ======================= BLOQUE 1: capa de enlace ======================
 * Devuelve en *off donde empieza la capa de red y en *tipo su EtherType.
 * Cada tipo de enlace pone una cabecera distinta delante de IP:
 *   Ethernet  : 14 B, EtherType en los bytes 12-13
 *   Linux SLL : 16 B, protocolo en los bytes 14-15  (tcpdump -i any)
 *   Linux SLL2: 20 B, protocolo en los bytes 0-1    (tcpdump -i any, libpcap >= 1.10)
 *   NULL/LOOP : 4 B con la familia de direcciones   (loopback de Windows/BSD)
 *   RAW       : sin cabecera, empieza directamente IP
 * En NULL/LOOP/RAW no hay EtherType: se deduce de la version de IP.
 * Devuelve -1 si el paquete es demasiado corto.                          */
static int capa_enlace(const u_char *pkt, uint32_t caplen, size_t *off, uint16_t *tipo)
{
    size_t o;
    switch (enlace) {
        case DLT_EN10MB:
            if (caplen < ETH_HLEN) return -1;
            *tipo = ntohs(((const struct eth_hdr *)pkt)->type);
            *off = ETH_HLEN;
            return 0;
        case DLT_LINUX_SLL:
            if (caplen < SLL_HLEN) return -1;
            *tipo = leer_be16(pkt + 14);
            *off = SLL_HLEN;
            return 0;
        case DLT_LINUX_SLL2:
            if (caplen < SLL2_HLEN) return -1;
            *tipo = leer_be16(pkt);
            *off = SLL2_HLEN;
            return 0;
        case DLT_NULL:
        case DLT_LOOP:
            o = NULL_HLEN;
            break;
        default:                     /* DLT_RAW, DLT_IPV4, DLT_IPV6       */
            o = 0;
            break;
    }
    if (caplen < o + 1) return -1;
    uint8_t version = pkt[o] >> 4;
    *tipo = version == 4 ? ETHERTYPE_IPV4 : version == 6 ? ETHERTYPE_IPV6 : 0;
    *off = o;
    return 0;
}

static int enlace_soportado(int dlt)
{
    return dlt == DLT_EN10MB || dlt == DLT_LINUX_SLL || dlt == DLT_LINUX_SLL2 ||
           dlt == DLT_NULL || dlt == DLT_LOOP || dlt == DLT_RAW ||
           dlt == DLT_IPV4 || dlt == DLT_IPV6;
}

/* --- callback de pcap ---------------------------------------------------
 * Se invoca una vez por paquete capturado.
 *   hdr->caplen : bytes realmente capturados (puede ser < len si hay snaplen)
 *   hdr->len    : bytes que habia en el cable
 * SIEMPRE hay que comprobar caplen antes de leer: si la traza se capturo con
 * un snaplen corto, leer mas alla es un desbordamiento.
 */

/* Lee todos los registros TLS que ya esten completos en el sentido d.
 * Normalmente es uno (el ClientHello o el ServerHello); tras un
 * HelloRetryRequest el cliente manda otro ClientHello detras.          */
static void leer_registros(struct flujo *f, int d)
{
    struct sentido *s = &f->dir[d];
    const uint8_t *rec;
    uint32_t rlen;
    int r;
    while (!f->terminado && !s->fin && (r = siguiente_registro(s, &rec, &rlen)) != 0) {
        if (r < 0) { parar_sentido(f, d); break; }   /* no es TLS: ignorar */
        est.registros_completos++;
        if (verbose) {
            char a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
            ip_str(f->ipv, d == 0 ? f->ip_a : f->ip_b, a, sizeof a);
            ip_str(f->ipv, d == 0 ? f->ip_b : f->ip_a, b, sizeof b);
            fprintf(info, "  >> %s:%u -> %s:%u  registro TLS tipo %u completo: %u bytes\n",
                    a, d == 0 ? f->puerto_a : f->puerto_b, b, d == 0 ? f->puerto_b : f->puerto_a,
                    rec[0], rlen);
        }
        procesar_registro(f, d, rec, rlen);       /* BLOQUE 4             */
        s->inicio += rlen;
    }
}

/* ======================= BLOQUE 9: QUIC ================================
 * En QUIC (HTTP/3, UDP 443) el handshake es el mismo TLS 1.3, pero no va
 * en registros TLS: va en tramas CRYPTO dentro de paquetes "Initial", y
 * esos paquetes van cifrados. La clave, sin embargo, no es secreta: se
 * calcula a partir del Destination Connection ID que el cliente pone en
 * su primer Initial (RFC 9001, 5.2). Asi que cualquier observador puede
 * descifrar el ClientHello y el ServerHello, que es todo lo que necesita
 * la sonda. Pasos para cada paquete Initial:
 *   1. Claves: HKDF-Extract(sal de la version, DCID) -> "client in" /
 *      "server in" -> "quic key", "quic iv", "quic hp".
 *   2. Quitar la proteccion de cabecera: AES-ECB(hp, 16 bytes de muestra)
 *      da una mascara para el primer byte y el numero de paquete.
 *   3. Descifrar la carga con AES-128-GCM (nonce = iv XOR numero).
 *   4. Leer las tramas: las CRYPTO se colocan por su offset (como los
 *      bytes de TCP) y de ahi salen ClientHello y ServerHello completos.
 * El resto del trafico QUIC (cabecera corta) va cifrado con claves de
 * verdad y se ignora.                                                    */
#define QUIC_V1 0x00000001u
#define QUIC_V2 0x6b3343cfu
static const uint8_t SAL_V1[20] = {0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,
                                   0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a};
static const uint8_t SAL_V2[20] = {0x0d,0xed,0xe3,0xde,0xf7,0x00,0xa6,0xdb,0x81,0x93,
                                   0x81,0xbe,0x6e,0x26,0x9d,0xcb,0xf9,0xbd,0x2e,0xd9};

/* Entero de longitud variable de QUIC: los 2 bits altos dan 1, 2, 4 u 8 B */
static int q_varint(const uint8_t *p, uint32_t n, uint32_t *pos, uint64_t *v)
{
    if (*pos >= n) return 0;
    uint32_t l = 1u << (p[*pos] >> 6);
    if (*pos + l > n) return 0;
    uint64_t x = p[*pos] & 0x3f;
    for (uint32_t i = 1; i < l; i++) x = x << 8 | p[*pos + i];
    *pos += l;
    *v = x;
    return 1;
}

/* HKDF-Expand-Label de TLS 1.3 (RFC 8446, 7.1) con contexto vacio.
 * Todas las salidas que hacen falta caben en un bloque de SHA-256.     */
static void q_expand(const uint8_t *secreto, const char *etiqueta, uint8_t *out, uint8_t l)
{
    uint8_t info[64], t[32];
    size_t e = strlen(etiqueta), n = 0;
    info[n++] = 0; info[n++] = l;
    info[n++] = (uint8_t)(6 + e);
    memcpy(info + n, "tls13 ", 6); n += 6;
    memcpy(info + n, etiqueta, e); n += e;
    info[n++] = 0;                      /* contexto vacio */
    info[n++] = 1;                      /* contador del primer bloque */
    unsigned int tl = 32;
    HMAC(EVP_sha256(), secreto, 32, info, n, t, &tl);
    memcpy(out, t, l);
}

/* Claves Initial de cliente ([0]) y servidor ([1]) a partir del DCID */
static void q_claves(struct flujo *f, const uint8_t *dcid, uint8_t dl, uint32_t ver)
{
    uint8_t inicial[32], sec[32];
    unsigned int l = 32;
    int v2 = ver == QUIC_V2;
    HMAC(EVP_sha256(), v2 ? SAL_V2 : SAL_V1, 20, dcid, dl, inicial, &l);   /* HKDF-Extract */
    for (int i = 0; i < 2; i++) {
        q_expand(inicial, i == 0 ? "client in" : "server in", sec, 32);
        q_expand(sec, v2 ? "quicv2 key" : "quic key", f->q_clave[i], 16);
        q_expand(sec, v2 ? "quicv2 iv"  : "quic iv",  f->q_iv[i], 12);
        q_expand(sec, v2 ? "quicv2 hp"  : "quic hp",  f->q_hp[i], 16);
    }
    f->q_version = ver;
}

/* Quita la proteccion de cabecera y descifra un paquete Initial.
 * pkt: paquete entero; pn_off: donde empieza el numero de paquete;
 * fin: donde acaba (segun el campo Length). Deja el texto en claro en
 * out y su longitud en *n_out. Devuelve 1 si la etiqueta GCM cuadra.  */
static int q_descifrar(const struct flujo *f, int k, const uint8_t *pkt, uint32_t pn_off,
                       uint32_t fin, uint8_t *out, uint32_t *n_out)
{
    if (pn_off + 4 + 16 > fin) return 0;
    uint8_t mascara[32];
    int l = 0, ok = 0;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (!c) return 0;
    if (EVP_EncryptInit_ex(c, EVP_aes_128_ecb(), NULL, f->q_hp[k], NULL) == 1) {
        EVP_CIPHER_CTX_set_padding(c, 0);
        ok = EVP_EncryptUpdate(c, mascara, &l, pkt + pn_off + 4, 16) == 1;
    }
    if (!ok) { EVP_CIPHER_CTX_free(c); return 0; }

    uint8_t cab[64 + 1024];             /* cabecera en claro = datos asociados (AAD) */
    uint8_t b0 = pkt[0] ^ (mascara[0] & 0x0f);
    uint32_t pnl = (b0 & 3u) + 1, pn = 0;
    if (pn_off + pnl > sizeof cab || pn_off + pnl + 16 > fin) { EVP_CIPHER_CTX_free(c); return 0; }
    memcpy(cab, pkt, pn_off + pnl);
    cab[0] = b0;
    for (uint32_t i = 0; i < pnl; i++) {
        cab[pn_off + i] = pkt[pn_off + i] ^ mascara[1 + i];
        pn = pn << 8 | cab[pn_off + i];
    }
    uint8_t nonce[12];
    memcpy(nonce, f->q_iv[k], 12);
    for (int i = 0; i < 4; i++) nonce[11 - i] ^= (uint8_t)(pn >> (8 * i));

    const uint8_t *cifrado = pkt + pn_off + pnl;
    uint32_t nc = fin - pn_off - pnl - 16;
    ok = EVP_DecryptInit_ex(c, EVP_aes_128_gcm(), NULL, f->q_clave[k], nonce) == 1 &&
         EVP_DecryptUpdate(c, NULL, &l, cab, (int)(pn_off + pnl)) == 1 &&
         EVP_DecryptUpdate(c, out, &l, cifrado, (int)nc) == 1 &&
         EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(cifrado + nc)) == 1 &&
         EVP_DecryptFinal_ex(c, out + l, &l) == 1;
    EVP_CIPHER_CTX_free(c);
    *n_out = nc;
    return ok;
}

/* Mensajes de handshake completos del flujo CRYPTO del sentido d.
 * Aqui no hay registros TLS: el flujo es tipo (1) + longitud (3) + cuerpo. */
static void q_leer_mensajes(struct flujo *f, int d)
{
    struct sentido *s = &f->dir[d];
    while (!f->terminado && !s->fin && s->buf && s->contiguos >= s->inicio + TLS_HS_HLEN) {
        const uint8_t *m = s->buf + s->inicio;
        uint32_t mlen = (uint32_t)m[1] << 16 | (uint32_t)m[2] << 8 | m[3];
        if (mlen > STREAM_MAX - TLS_HS_HLEN) { parar_sentido(f, d); return; }
        if (s->contiguos < s->inicio + TLS_HS_HLEN + mlen) return;     /* faltan bytes */
        est.registros_completos++;
        procesar_mensaje(f, d, m[0], m + TLS_HS_HLEN, mlen);
        s->inicio += TLS_HS_HLEN + mlen;
    }
}

/* Tramas del Initial descifrado. Devuelve 0 si alguna no se entiende. */
static int q_tramas(struct flujo *f, int d, const uint8_t *p, uint32_t n)
{
    uint32_t pos = 0;
    uint64_t t, a, b, c;
    while (pos < n) {
        if (!q_varint(p, n, &pos, &t)) return 0;
        switch (t) {
            case 0x00: case 0x01: break;                    /* PADDING, PING */
            case 0x02: case 0x03:                           /* ACK */
                if (!q_varint(p, n, &pos, &a) || !q_varint(p, n, &pos, &a) ||
                    !q_varint(p, n, &pos, &c) || !q_varint(p, n, &pos, &a)) return 0;
                for (uint64_t i = 0; i < c; i++)
                    if (!q_varint(p, n, &pos, &a) || !q_varint(p, n, &pos, &a)) return 0;
                if (t == 0x03)
                    for (int i = 0; i < 3; i++) if (!q_varint(p, n, &pos, &a)) return 0;
                break;
            case 0x06: {                                    /* CRYPTO */
                if (!q_varint(p, n, &pos, &a) || !q_varint(p, n, &pos, &b) || b > n - pos) return 0;
                struct sentido *s = &f->dir[d];
                if (!s->fin && a < STREAM_MAX)
                    insertar_segmento(s, (uint32_t)a, p + pos, (uint32_t)b);   /* isn = 0 */
                pos += (uint32_t)b;
                break;
            }
            case 0x1c: case 0x1d: {                         /* CONNECTION_CLOSE */
                if (!q_varint(p, n, &pos, &a)) return 0;
                if (t == 0x1c && !q_varint(p, n, &pos, &b)) return 0;
                if (!q_varint(p, n, &pos, &c) || c > n - pos) return 0;
                pos += (uint32_t)c;
                est.q_cierres++;
                /* Error 0x01XX = alerta TLS XX (RFC 9001, 4.8). Es el
                 * equivalente QUIC del Alert en claro de TCP (BLOQUE 6). */
                if (d != f->q_cli && f->n_ch > 0 && !f->hay_sh && !f->terminado &&
                    a >= 0x100 && a <= 0x1ff) {
                    f->hay_alerta = 1;
                    f->alerta_nivel = 2;
                    f->alerta_desc = (uint8_t)(a & 0xff);
                    est.alertas++;
                    terminar(f);
                }
                break;
            }
            default: return 0;          /* no deberia haber otras en un Initial */
        }
    }
    return 1;
}

/* Un datagrama UDP del puerto: puede llevar varios paquetes QUIC juntos
 * (por ejemplo, Initial + Handshake del servidor). Solo interesan los
 * Initial; los demas se saltan con su campo Length.                     */
static void analizar_quic(uint8_t ipv, const uint8_t *src, uint16_t sport,
                          const uint8_t *dst, uint16_t dport, const uint8_t *u, uint32_t n)
{
    static uint8_t claro[2048];
    uint32_t p = 0;
    while (p + 7 < n) {
        const uint8_t *q = u + p;
        if (!(q[0] & 0x80) || !(q[0] & 0x40)) return;        /* cabecera corta: cifrado */
        uint32_t ver = (uint32_t)q[1] << 24 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 8 | q[4];
        if (ver == 0) return;                                 /* Version Negotiation */
        if (ver != QUIC_V1 && ver != QUIC_V2) { est.q_otra_version++; return; }
        uint32_t tipo = (q[0] >> 4) & 3;
        int initial = ver == QUIC_V1 ? tipo == 0 : tipo == 1;
        int retry   = ver == QUIC_V1 ? tipo == 3 : tipo == 0;
        if (retry) return;                                    /* sin campo Length */

        uint32_t m = n - p, pos = 5;
        uint64_t v;
        uint8_t dl = q[pos++];
        if (dl > 20 || pos + dl + 1 > m) return;
        const uint8_t *dcid = q + pos;
        pos += dl;
        uint8_t sl = q[pos++];
        if (sl > 20 || pos + sl > m) return;
        pos += sl;
        if (initial) {                                        /* Token */
            if (!q_varint(q, m, &pos, &v) || v > m - pos) return;
            pos += (uint32_t)v;
        }
        if (!q_varint(q, m, &pos, &v) || v > m - pos) return; /* Length */
        uint32_t fin = pos + (uint32_t)v;

        if (initial && fin - pos <= sizeof claro + 20) {
            est.q_initial++;
            int d;
            struct flujo *f = buscar_flujo(ipv, src, sport, dst, dport, &d, 0, 1);
            uint32_t nc = 0;
            int k = -1;
            if (f) {
                k = d == f->q_cli ? 0 : 1;
                if (!q_descifrar(f, k, q, pos, fin, claro, &nc)) {
                    /* Tras un Retry el cliente cambia de DCID y de claves */
                    struct flujo tmp;
                    if (k == 0) {
                        q_claves(&tmp, dcid, dl, ver);
                        if (q_descifrar(&tmp, 0, q, pos, fin, claro, &nc)) q_claves(f, dcid, dl, ver);
                        else k = -1;
                    } else k = -1;
                }
            } else {
                /* Flujo nuevo solo si el paquete se descifra como Initial de
                 * cliente con claves de su propio DCID: asi se sabe que es
                 * el cliente y que de verdad es QUIC.                       */
                struct flujo tmp;
                q_claves(&tmp, dcid, dl, ver);
                if (q_descifrar(&tmp, 0, q, pos, fin, claro, &nc)) {
                    f = buscar_flujo(ipv, src, sport, dst, dport, &d, 1, 1);
                    if (f) {
                        q_claves(f, dcid, dl, ver);
                        f->q_cli = (int8_t)d;
                        f->dir[0].tiene_isn = f->dir[1].tiene_isn = 1;   /* offset 0 = byte 0 */
                        est.q_flujos++;
                        k = 0;
                    }
                }
            }
            if (k < 0) est.q_no_descifrados++;
            else {
                est.q_descifrados++;
                f->t_ultimo = t_paquete;
                if (!f->terminado) {
                    /* Si alguna trama no se entiende, se aprovecha lo leido antes */
                    if (!q_tramas(f, d, claro, nc)) est.q_tramas_raras++;
                    q_leer_mensajes(f, d);
                }
                if (f->terminado) { liberar_sentido(&f->dir[0]); liberar_sentido(&f->dir[1]); }
            }
        }
        p += fin;
    }
}

/* ======================= BLOQUE 8: STARTTLS ============================
 * Mientras la conexion va en claro, s->inicio hace de cursor de lectura
 * de lineas. Cuando el servidor acepta la orden, s->inicio queda justo
 * donde empieza TLS en cada sentido y a partir de ahi todo sigue igual.  */
#define ST_MAX_CLARO 16384      /* si no hay STARTTLS en 16 KB, no lo habra */

/* Siguiente linea completa del sentido s: [*ini, *fin) sin el CR LF.
 * Avanza s->inicio detras del LF. Devuelve 0 si aun no hay linea entera. */
static int st_linea(struct sentido *s, uint32_t *ini, uint32_t *fin)
{
    if (!s->buf) return 0;
    for (uint32_t i = s->inicio; i < s->contiguos; i++) {
        if (s->buf[i] != '\n') continue;
        *ini = s->inicio;
        *fin = (i > s->inicio && s->buf[i - 1] == '\r') ? i - 1 : i;
        s->inicio = i + 1;
        return 1;
    }
    return 0;
}

/* Compara sin distinguir mayusculas una linea con un texto (prefijo o entera) */
static int st_igual(const uint8_t *l, uint32_t n, const char *t, int prefijo)
{
    size_t k = strlen(t);
    if (n < k || (!prefijo && n != k)) return 0;
    for (size_t i = 0; i < k; i++) {
        uint8_t c = l[i];
        if (c >= 'a' && c <= 'z') c -= 32;
        if (c != (uint8_t)t[i]) return 0;
    }
    return 1;
}

/* Es esta linea del cliente la orden que pide pasar a TLS? */
static int st_es_orden(struct flujo *f, const uint8_t *l, uint32_t n)
{
    while (n > 0 && l[n - 1] == ' ') n--;
    switch (f->st_proto) {
        case ST_SMTP: return st_igual(l, n, "STARTTLS", 0);
        case ST_POP3: return st_igual(l, n, "STLS", 0);
        case ST_FTP:  return st_igual(l, n, "AUTH TLS", 1) || st_igual(l, n, "AUTH SSL", 1);
        case ST_IMAP: {                                 /* "<etiqueta> STARTTLS" */
            uint32_t e = 0;
            while (e < n && l[e] != ' ') e++;
            if (e == 0 || e >= sizeof f->st_tag || e + 1 >= n) return 0;
            if (!st_igual(l + e + 1, n - e - 1, "STARTTLS", 0)) return 0;
            memcpy(f->st_tag, l, e);
            f->st_tag[e] = '\0';
            return 1;
        }
    }
    return 0;
}

/* Respuesta del servidor a la orden: 1 acepta, -1 rechaza, 0 otra linea */
static int st_respuesta(struct flujo *f, const uint8_t *l, uint32_t n)
{
    switch (f->st_proto) {
        case ST_SMTP: case ST_FTP: {                    /* "220 Ready", "234 ..." */
            if (n < 3 || l[0] < '0' || l[0] > '9') return 0;
            if (n > 3 && l[3] == '-') return 0;         /* linea intermedia "220-" */
            int cod = (l[0] - '0') * 100 + (l[1] - '0') * 10 + (l[2] - '0');
            if (cod == (f->st_proto == ST_SMTP ? 220 : 234)) return 1;
            return (l[0] == '4' || l[0] == '5') ? -1 : 0;
        }
        case ST_POP3:
            if (st_igual(l, n, "+OK", 1))  return 1;
            if (st_igual(l, n, "-ERR", 1)) return -1;
            return 0;
        case ST_IMAP: {                                 /* "a1 OK ...", "* ..." se salta */
            size_t k = strlen(f->st_tag);
            if (n <= k || memcmp(l, f->st_tag, k) || l[k] != ' ') return 0;
            if (st_igual(l + k + 1, n - k - 1, "OK", 1)) return 1;
            return -1;                                  /* NO o BAD */
        }
    }
    return 0;
}

/* La conexion no paso a TLS (no hubo orden o el servidor la rechazo) */
static void st_sin_tls(struct flujo *f, int rechazada)
{
    f->st_estado = ST_SIN;
    if (rechazada) est.st_rechazado++; else est.st_sin++;
    parar_sentido(f, 0);
    parar_sentido(f, 1);
    liberar_sentido(&f->dir[0]);
    liberar_sentido(&f->dir[1]);
}

/* Avanza el dialogo en claro con lo que haya llegado. */
static void st_avanzar(struct flujo *f)
{
    int c = f->st_cli, v = 1 - c;
    struct sentido *sc = &f->dir[c], *sv = &f->dir[v];
    uint32_t ini, fin;

    if (f->st_estado == ST_CLARO && sc->buf) {
        if (f->st_proto == ST_PGSQL) {              /* SSLRequest: longitud 8, codigo 80877103 */
            static const uint8_t ssl_req[8] = {0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f};
            if (sc->contiguos >= 8) {
                if (memcmp(sc->buf, ssl_req, 8)) { st_sin_tls(f, 0); return; }
                sc->inicio = 8;
                f->st_marca = sv->contiguos;
                f->st_estado = ST_ORDEN;
            }
        } else {
            while (f->st_estado == ST_CLARO && st_linea(sc, &ini, &fin))
                if (st_es_orden(f, sc->buf + ini, fin - ini)) {
                    /* Lo que el servidor haya mandado hasta ahora es anterior
                     * a la orden: su respuesta viene despues de st_marca.   */
                    f->st_marca = sv->contiguos;
                    f->st_estado = ST_ORDEN;
                }
            if (f->st_estado == ST_CLARO &&
                (sc->inicio > ST_MAX_CLARO || sc->contiguos - sc->inicio > 4096)) {
                st_sin_tls(f, 0); return;
            }
        }
    }

    if (f->st_estado == ST_ORDEN && sv->buf) {
        if (sv->inicio < f->st_marca) sv->inicio = f->st_marca;
        int r = 0;
        if (f->st_proto == ST_PGSQL) {
            if (sv->contiguos > sv->inicio) {
                r = sv->buf[sv->inicio] == 'S' ? 1 : -1;
                sv->inicio++;
            }
        } else {
            while (r == 0 && st_linea(sv, &ini, &fin))
                r = st_respuesta(f, sv->buf + ini, fin - ini);
        }
        if (r < 0) { st_sin_tls(f, 1); return; }
        if (r > 0) {
            /* Desde aqui, en los dos sentidos, todo es TLS */
            f->st_estado = ST_TLS;
            est.st_tls++;
            leer_registros(f, c);
            leer_registros(f, v);
        }
    }
}

static void analizar_paquete(u_char *user,
                             const struct pcap_pkthdr *hdr,
                             const u_char *pkt)
{
    (void)user;
    est.total++;
    t_paquete = hdr->ts;
    expulsar_inactivos();                           /* BLOQUE 7 */

    size_t off = 0;                 /* desplazamiento acumulado             */
    const uint32_t caplen = hdr->caplen;
    uint16_t type;

    /* ---------------- enlace ---------------- */
    if (capa_enlace(pkt, caplen, &off, &type) < 0) { est.truncados++; return; }

    /* ---------------- etiquetas VLAN ----------------
     * Pueden venir encadenadas (QinQ). Avanzamos mientras haya.
     */
    int nvlan = 0;
    while ((type == ETHERTYPE_VLAN || type == ETHERTYPE_QINQ)
           && nvlan < MAX_VLAN) {
        if (caplen < off + VLAN_HLEN) { est.truncados++; return; }
        const struct vlan_hdr *v = (const struct vlan_hdr *)(pkt + off);
        if (verbose) {
            fprintf(info, "      VLAN id=%u\n", ntohs(v->tci) & 0x0FFF);
        }
        type = ntohs(v->type);
        off += VLAN_HLEN;
        nvlan++;
    }
    if (nvlan) est.con_vlan++;

    /* ---------------- capa de red ----------------
     * Al salir de aqui: ipv, src, dst (16 B, IPv4 en los 4 primeros),
     * proto (protocolo de transporte), off apuntando a la cabecera de
     * transporte y payload_len con lo que mide segun la cabecera IP.    */
    uint8_t ipv, proto;
    uint8_t src[16] = {0}, dst[16] = {0};
    int payload_len;

    if (type == ETHERTYPE_ARP) { est.arp++; est.no_ip++; return; }

    if (type == ETHERTYPE_IPV4) {
        if (caplen < off + (int)sizeof(struct ip_hdr)) { est.truncados++; return; }
        const struct ip_hdr *ip = (const struct ip_hdr *)(pkt + off);
        if (IP_V(ip) != 4) { est.no_ip++; return; }

        int ip_hl = IP_HL(ip);                  /* NO asumir 20: puede haber opciones */
        if (ip_hl < 20) { est.truncados++; return; }
        if (caplen < off + (uint32_t)ip_hl) { est.truncados++; return; }

        uint32_t ip_len = ntohs(ip->len);       /* longitud total segun IP      */
        uint16_t frag   = ntohs(ip->off);
        est.ipv4++;

        /* TCP Segmentation Offload (TSO/LSO): al capturar en el propio
         * equipo que envia (Npcap en Windows, o Linux con TSO), el sistema
         * entrega a la tarjeta un "super-segmento" de hasta 64 KB con la
         * longitud IP a 0, y es la tarjeta quien lo trocea y la rellena.
         * La captura se hace antes, asi que el campo llega a 0. En ese caso
         * la unica longitud fiable es la capturada.                        */
        if (ip_len == 0) {
            ip_len = caplen - (uint32_t)off;
            est.tso++;
        }

        /* Un fragmento no se puede analizar sin reensamblado IP (el
         * primero si lleva TCP, pero cortado). Se cuentan y se descartan. */
        if ((frag & IP_OFFMASK) != 0 || (frag & IP_MF)) { est.fragmentos++; return; }

        /* Longitud del payload segun IP, no segun lo que nos dio pcap.
         * Ethernet rellena las tramas cortas hasta 60 B; fiarse de caplen
         * haria procesar relleno como si fueran datos.                    */
        payload_len = (int)ip_len - ip_hl;
        if (payload_len < 0) { est.truncados++; return; }

        ipv = 4; proto = ip->proto;
        memcpy(src, ip->src, 4);
        memcpy(dst, ip->dst, 4);
        off += ip_hl;
    } else if (type == ETHERTYPE_IPV6) {
        if (caplen < off + IP6_HLEN) { est.truncados++; return; }
        const struct ip6_hdr_ *ip6 = (const struct ip6_hdr_ *)(pkt + off);
        if ((pkt[off] >> 4) != 6) { est.no_ip++; return; }
        est.ipv6++;

        uint32_t resto = ntohs(ip6->plen);      /* bytes tras los 40 fijos  */
        /* Igual que en IPv4: con TSO la longitud llega a 0 (o seria un
         * jumbograma, que en la practica no se usa). Se toma la capturada. */
        if (resto == 0 && caplen > off + IP6_HLEN) {
            resto = caplen - (uint32_t)off - IP6_HLEN;
            est.tso++;
        }
        uint8_t nxt = ip6->nxt;
        memcpy(src, ip6->src, 16);
        memcpy(dst, ip6->dst, 16);
        off += IP6_HLEN;

        /* Cabeceras de extension: se saltan hasta llegar al transporte.
         * Casi siempre no hay ninguna, pero si las hay estan aqui.
         *   0 hop-by-hop, 43 routing, 60 destination: long = (byte1+1)*8
         *   51 AH: long = (byte1+2)*4
         *   44 fragment: 8 B fijos                                          */
        for (int k = 0; k < 8; k++) {
            if (nxt == 0 || nxt == 43 || nxt == 60 || nxt == 51) {
                if (resto < 2 || caplen < off + 2) { est.truncados++; return; }
                uint32_t hl = nxt == 51 ? (pkt[off + 1] + 2u) * 4 : (pkt[off + 1] + 1u) * 8;
                if (hl > resto || caplen < off + hl) { est.truncados++; return; }
                nxt = pkt[off];
                off += hl; resto -= hl;
            } else if (nxt == 44) {
                if (resto < 8 || caplen < off + 8) { est.truncados++; return; }
                uint16_t fo = leer_be16(pkt + off + 2);
                /* offset != 0 o "more fragments": fragmento de verdad.
                 * Si no, es un fragmento "atomico" y se puede seguir.     */
                if ((fo & 0xFFF8) != 0 || (fo & 1)) { est.fragmentos++; return; }
                nxt = pkt[off];
                off += 8; resto -= 8;
            } else {
                break;
            }
        }
        ipv = 6; proto = nxt;
        payload_len = (int)resto;
    } else {
        est.no_ip++;
        return;
    }

    switch (proto) {
        case IPPROTO_TCP_: est.tcp++; break;
        case IPPROTO_UDP_:                                  /* BLOQUE 9: QUIC */
            est.udp++;
            if (quic_activo && payload_len >= 8 && caplen >= off + 8) {
                uint16_t up_o = leer_be16(pkt + off), up_d = leer_be16(pkt + off + 2);
                uint32_t ulen = (uint32_t)payload_len - 8;
                if ((puerto_activo(up_o) || puerto_activo(up_d)) && caplen >= off + 8 + ulen) {
                    est.udp_puerto++;
                    analizar_quic(ipv, src, up_o, dst, up_d, pkt + off + 8, ulen);
                }
            }
            return;
        default:           est.otros_proto++; return;
    }

    /* ================= BLOQUE 2: TCP ================= */
    if (payload_len < TCP_HLEN_MIN || caplen < off + TCP_HLEN_MIN) {
        est.tcp_malformados++; return;
    }
    const struct tcp_hdr *tcp = (const struct tcp_hdr *)(pkt + off);

    int tcp_hl = TCP_HL(tcp);                       /* NO asumir 20         */
    if (tcp_hl < TCP_HLEN_MIN || tcp_hl > payload_len) {
        est.tcp_malformados++; return;
    }

    uint16_t sport = ntohs(tcp->sport);
    uint16_t dport = ntohs(tcp->dport);

    /* Filtro de puertos: nos vale en cualquiera de los dos sentidos. Con
     * -p all no se filtra: se reconoce TLS por el contenido (el primer
     * registro de cada sentido tiene que empezar por 0x16 0x03).          */
    if (!puerto_activo(sport) && !puerto_activo(dport)) return;
    est.tcp_puerto++;

    /* Datos de aplicacion: lo que queda tras la cabecera TCP, medido con
     * la longitud de IP (no con caplen, por el relleno de Ethernet).     */
    uint32_t datos_len = (uint32_t)(payload_len - tcp_hl);
    const u_char *datos = pkt + off + tcp_hl;

    /* Si el snaplen corto la captura, faltan datos: no se pueden analizar */
    if (caplen < off + (uint32_t)tcp_hl + datos_len) {
        est.truncados++; return;
    }

    if (datos_len > 0) {
        est.tcp_con_datos++;
        est.bytes_datos += datos_len;
        /* Un registro TLS de handshake empieza por 0x16 0x03 */
        if (datos_len >= 5 && datos[0] == TLS_HANDSHAKE && datos[1] == 0x03)
            est.tcp_tls_hs++;
    }

    if (verbose) {
        char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN], fl[32];
        ip_str(ipv, src, s, sizeof s);
        ip_str(ipv, dst, d, sizeof d);
        flags_str(tcp->flags, fl, sizeof fl);
        fprintf(info, "  #%-4" PRIu64 " %s:%u -> %s:%u  [%s]  seq=%u ack=%u  "
                "tcp_hl=%d  len=%u",
                est.total, s, sport, d, dport, fl,
                ntohl(tcp->seq), ntohl(tcp->ack), tcp_hl, datos_len);
        if (datos_len >= 5 && datos[0] == TLS_HANDSHAKE && datos[1] == 0x03)
            fprintf(info, "  <- empieza registro TLS handshake (%u bytes)",
                    (unsigned)((datos[3] << 8) | datos[4]) + 5);
        fprintf(info, "\n");
    }

    /* ================= BLOQUE 3: flujo y reensamblado ================= */
    int syn = tcp->flags & TH_SYN, ack = tcp->flags & TH_ACK;
    int d;
    /* BLOQUE 7: sin SYN, solo se crea el flujo si el segmento empieza un
     * registro TLS de handshake. Un segmento de datos a mitad de una
     * conexion que no conocemos (la captura empezo con ella abierta, o se
     * expulso por inactividad) no se podria analizar y solo gastaria memoria. */
    int empieza_tls = datos_len >= TLS_REC_HLEN && datos[0] == TLS_HANDSHAKE && datos[1] == 0x03;
    struct flujo *f = buscar_flujo(ipv, src, sport, dst, dport, &d, syn || empieza_tls, 0);
    if (!f) return;

    /* SYN nuevo sobre un flujo que ya tenia TLS: el cliente ha reutilizado
     * el mismo puerto origen para otra conexion. Se cierra la anterior.   */
    if (syn && !ack && (f->terminado || f->n_ch > 0)) {
        cerrar_flujo(f);
        est.flujos_cerrados++;
        f = buscar_flujo(ipv, src, sport, dst, dport, &d, 1, 0);
        if (!f) return;
    }
    f->t_ultimo = t_paquete;
    struct sentido *s = &f->dir[d];
    uint32_t seq = ntohl(tcp->seq);

    /* BLOQUE 8: el SYN dice quien es el cliente y a que puerto va. Si es un
     * puerto de STARTTLS, la conexion empieza en claro.                  */
    if (syn && !f->st_proto && f->n_ch == 0) {
        int p = proto_starttls(ack ? sport : dport);    /* SYN-ACK: lo manda el servidor */
        if (p) {
            f->st_proto = (int8_t)p;
            f->st_cli = (int8_t)(ack ? 1 - d : d);
            f->st_estado = ST_CLARO;
            est.st_flujos++;
        }
    }

    /* El SYN fija el punto de partida: el primer byte de datos es ISN+1 */
    if (syn) {
        s->isn = seq + 1;
        s->tiene_isn = 1;
    }

    if (datos_len > 0 && !f->terminado && !s->fin) {
        /* Si la captura empezo con la conexion ya abierta no hemos visto el SYN.
         * Solo lo aceptamos si este segmento empieza un registro TLS.          */
        if (!s->tiene_isn) {
            if (datos_len >= TLS_REC_HLEN && datos[0] == TLS_HANDSHAKE && datos[1] == 0x03) {
                s->isn = seq;
                s->tiene_isn = 1;
            } else {
                parar_sentido(f, d);
            }
        }

        if (!s->fin) {
            insertar_segmento(s, seq, datos, datos_len);
            if (f->st_proto && f->st_estado < ST_TLS)
                st_avanzar(f);                          /* BLOQUE 8: aun en claro */
            else
                leer_registros(f, d);
        }

        /* Ya clasificada, o sin nada mas que leer: liberar memoria */
        if (f->terminado) { liberar_sentido(&f->dir[0]); liberar_sentido(&f->dir[1]); }
        else if (s->fin)  liberar_sentido(s);
    }

    /* Fin de la conexion: FIN en los dos sentidos o RST. Se informa de lo
     * pendiente y se libera el flujo entero.                              */
    /* BLOQUE 6: el servidor cierra (FIN o RST) despues del ClientHello sin
     * haber mandado ni ServerHello ni Alert. Se clasifica en ese momento.
     * Si el Alert venia en este mismo segmento, ya se proceso arriba.
     * Solo es un rechazo si el servidor cierra PRIMERO: si el cliente se
     * canso de esperar y cerro antes, el FIN del servidor es solo la
     * respuesta a ese cierre, y la conexion queda "sin_respuesta".       */
    if ((tcp->flags & (TH_FIN | TH_RST)) && !f->terminado && f->dir_cliente >= 0 &&
        d != f->dir_cliente && f->n_ch > 0 && !f->hay_sh && !f->hay_hrr &&
        !f->fin_visto[f->dir_cliente]) {
        f->cierre_srv = (tcp->flags & TH_RST) ? 'R' : 'F';
        est.cierres++;
        terminar(f);
    }

    if (tcp->flags & TH_FIN) f->fin_visto[d] = 1;
    if ((tcp->flags & TH_RST) || (f->fin_visto[0] && f->fin_visto[1])) {
        cerrar_flujo(f);
        est.flujos_cerrados++;
    }
}

/* --- resumen ------------------------------------------------------------ */
static void imprimir_resumen(void)
{
    FILE *o = info;
    fprintf(o, "\n--- Resumen -------------------------------------------\n");
    fprintf(o, "  Paquetes procesados .......... %" PRIu64 "\n", est.total);
    fprintf(o, "    con etiqueta VLAN .......... %" PRIu64 "\n", est.con_vlan);
    fprintf(o, "    truncados / malformados .... %" PRIu64 "\n", est.truncados);
    fprintf(o, "    no IP ...................... %" PRIu64 "   (ARP: %" PRIu64 ")\n",
            est.no_ip, est.arp);
    fprintf(o, "    IPv4 ....................... %" PRIu64 "\n", est.ipv4);
    fprintf(o, "    IPv6 ....................... %" PRIu64 "\n", est.ipv6);
    fprintf(o, "      fragmentos descartados ... %" PRIu64 "\n", est.fragmentos);
    if (est.tso)
        fprintf(o, "      longitud IP a 0 (TSO) .... %" PRIu64 "\n", est.tso);
    fprintf(o, "      TCP ...................... %" PRIu64 "\n", est.tcp);
    fprintf(o, "      UDP ...................... %" PRIu64 "\n", est.udp);
    fprintf(o, "      otros protocolos ......... %" PRIu64 "\n", est.otros_proto);
    fprintf(o, "  TCP puertos %s\n", todos_puertos ? "todos" : texto_puertos);
    fprintf(o, "    segmentos .................. %" PRIu64 "\n", est.tcp_puerto);
    fprintf(o, "      con datos ................ %" PRIu64 "  (%" PRIu64 " bytes)\n",
            est.tcp_con_datos, est.bytes_datos);
    fprintf(o, "      inicio de registro TLS ... %" PRIu64 "\n", est.tcp_tls_hs);
    fprintf(o, "    TCP malformados ............ %" PRIu64 "\n", est.tcp_malformados);
    fprintf(o, "  Reensamblado\n");
    fprintf(o, "    flujos ..................... %" PRIu64 "  (cerrados por FIN/RST: %" PRIu64 ")\n",
            est.flujos, est.flujos_cerrados);
    if (est.udp_puerto)                                  /* BLOQUE 9 */
        fprintf(o, "  QUIC (UDP de los puertos) .... %" PRIu64 " datagramas\n"
                   "    paquetes Initial ........... %" PRIu64 "  (descifrados %" PRIu64 ", no %" PRIu64 ")\n"
                   "    conexiones QUIC ............ %" PRIu64 "  (sin ClientHello completo: %" PRIu64 ")%s\n",
                est.udp_puerto, est.q_initial, est.q_descifrados, est.q_no_descifrados, est.q_flujos, est.q_sin_ch,
                est.q_otra_version ? "  (hay versiones de QUIC no soportadas)" : "");
    if (est.st_flujos)                                   /* BLOQUE 8 */
        fprintf(o, "    STARTTLS ................... %" PRIu64 " en claro: %" PRIu64 " pasan a TLS | %" PRIu64
                " rechazados | %" PRIu64 " sin STARTTLS\n", est.st_flujos, est.st_tls, est.st_rechazado, est.st_sin);
    if (est.flujos_expulsados)
        fprintf(o, "    expulsados por inactividad . %" PRIu64 "  (mas de %d s sin paquetes)\n",
                est.flujos_expulsados, INACTIVIDAD_S);
    fprintf(o, "    segmentos desordenados ..... %" PRIu64 "\n", est.desordenados);
    fprintf(o, "    retransmisiones ............ %" PRIu64 "\n", est.retransmisiones);
    fprintf(o, "    registros TLS completos .... %" PRIu64 "\n", est.registros_completos);
    if (est.sin_memoria)
        fprintf(o, "    SIN MEMORIA ................ %" PRIu64 "\n", est.sin_memoria);
    /* La clasificacion (conexiones, clientes, servidores) va en el resumen
     * PQ del BLOQUE 10, que se imprime al final de este.                  */
    if (est.tls_malformados)
        fprintf(o, "    mensajes TLS malformados ... %" PRIu64 "\n", est.tls_malformados);
    if (est.hs_partidos)
        fprintf(o, "    mensajes en varios registros %" PRIu64 "\n", est.hs_partidos);
    if (est.alertas || est.cierres)
        fprintf(o, "    sin ServerHello: Alert %" PRIu64 " | cierre %" PRIu64 "\n", est.alertas, est.cierres);
    if (est.long_incorrecta)
        fprintf(o, "    key_share de long. rara .... %" PRIu64 "\n", est.long_incorrecta);
    fprintf(o, "-------------------------------------------------------\n");
}

/* --- main --------------------------------------------------------------- */
static void uso(const char *prog)
{
    fprintf(stderr,
            "Uso: %s (-f traza.pcap | -i interfaz) [-p puertos] [-g grupos.csv]\n"
            "          [-F bpf|codigo] [-Q] [-o salida.ndjson] [-t] [-v]\n"
            "  -f  leer de un fichero pcap o pcapng\n"
            "  -i  capturar de una interfaz (requiere privilegios; 'any' = todas)\n"
            "  -p  puertos TCP: 443 (por defecto), una lista (443,993,8000-8100),\n"
            "      tls (los de TLS implicito: 443, 465, 636, 853, 993, 995, 8443...),\n"
            "      starttls (21, 25, 110, 143, 587, 5432: empiezan en claro)\n"
            "      o all (cualquier puerto; TLS se reconoce por el contenido)\n"
            "  -F  donde filtrar los puertos: bpf (filtro de libpcap; en vivo, en el\n"
            "      nucleo) o codigo (en la sonda). Por defecto: bpf con -i, codigo con -f\n"
            "  -Q  no analizar QUIC (por defecto se leen los Initial de QUIC en los\n"
            "      mismos puertos, por UDP)\n"
            "  -g  tabla de grupos (por defecto grupos_pqc.csv)\n"
            "  -o  escribir la salida en un fichero (por defecto, la pantalla)\n"
            "  -t  salida en texto legible en lugar de JSON\n"
            "  -v  imprimir una linea por segmento TCP del puerto (por stderr)\n"
            "\n"
            "Salida JSON: una linea por conexion (\"type\":\"connection\") y, al\n"
            "terminar, una por servidor (\"type\":\"server\"). Resumen por stderr.\n", prog);
}

int main(int argc, char **argv)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    const char *fichero = NULL, *interfaz = NULL, *fichero_salida = NULL;
    int opt;

    activar_puerto(443);       /* por defecto, solo HTTPS */
    while ((opt = getopt(argc, argv, "f:i:p:g:o:F:Qtvh")) != -1) {
        switch (opt) {
            case 'f': fichero  = optarg; break;
            case 'g': fichero_grupos = optarg; break;
            case 'i': interfaz = optarg; break;
            case 'o': fichero_salida = optarg; break;
            case 't': modo_texto = 1; break;
            case 'p':
                if (leer_puertos(optarg) != 0) { fprintf(stderr, "Puertos no validos: %s\n", optarg); return 1; }
                break;
            case 'v': verbose = 1; break;
            case 'Q': quic_activo = 0; break;           /* BLOQUE 9 */
            case 'F':
                if      (!strcmp(optarg, "bpf"))    filtro_bpf = 1;
                else if (!strcmp(optarg, "codigo")) filtro_bpf = 0;
                else { fprintf(stderr, "-F: usa bpf o codigo\n"); return 1; }
                break;
            default:  uso(argv[0]); return 1;
        }
    }
    if ((fichero && interfaz) || (!fichero && !interfaz)) {
        uso(argv[0]);
        return 1;
    }

    /* La salida (JSON o texto) va a la pantalla o a -o. Con JSON en
     * pantalla, los mensajes y el resumen van por stderr para que la
     * salida estandar sea NDJSON puro y se pueda pasar a jq con una tuberia. */
    salida = stdout;
    if (fichero_salida) {
        salida = fopen(fichero_salida, "w");
        if (!salida) { perror(fichero_salida); return 1; }
    }
    info = (modo_texto && !fichero_salida) ? stdout : stderr;

    if (cargar_grupos(fichero_grupos) <= 0) {
        fprintf(stderr, "No se pudo leer la tabla de grupos %s (usa -g ruta)\n", fichero_grupos);
        return 1;
    }
    fprintf(info, "Tabla de grupos: %d grupos de %s\n", n_grupos_tabla, fichero_grupos);

    signal(SIGINT, manejar_senal);

    if (fichero) {
        descr = pcap_open_offline(fichero, errbuf);
        if (!descr) {
            fprintf(stderr, "Error abriendo %s: %s\n", fichero, errbuf);
            return 1;
        }
        fprintf(info, "Leyendo %s\n", fichero);
    } else {
        /* snaplen 65535: queremos el paquete entero. Un snaplen corto
         * cortaria justo el key_share, que es lo que nos interesa.        */
        descr = pcap_open_live(interfaz, 65535, 1 /*promiscuo*/, 100, errbuf);
        if (!descr) {
            fprintf(stderr, "Error abriendo %s: %s\n", interfaz, errbuf);
            return 1;
        }
        fprintf(info, "Capturando en %s (Ctrl+C para parar)\n", interfaz);
        /* En vivo, que cada conexion salga en cuanto se clasifica */
        setvbuf(salida, NULL, _IOLBF, 0);

    }

    /* BLOQUE 7: filtro BPF (en vivo, en el nucleo: solo llegan a la sonda
     * los segmentos de los puertos pedidos, en lugar de todo el trafico). */
    if (filtro_bpf < 0) filtro_bpf = interfaz != NULL;
    if (filtro_bpf) {
        struct bpf_program bpf;
        construir_filtro(texto_filtro, sizeof texto_filtro);
        if (pcap_compile(descr, &bpf, texto_filtro, 1, PCAP_NETMASK_UNKNOWN) != 0 ||
            pcap_setfilter(descr, &bpf) != 0) {
            fprintf(stderr, "No se pudo aplicar el filtro BPF \"%s\": %s\n",
                    texto_filtro, pcap_geterr(descr));
            pcap_close(descr);
            return 1;
        }
        pcap_freecode(&bpf);
        fprintf(info, "Filtro de puertos: BPF \"%s\"\n", texto_filtro);
    } else {
        fprintf(info, "Filtro de puertos: en el codigo de la sonda\n");
    }

    /* Cada tipo de enlace pone una cabecera distinta delante de IP
     * (ver capa_enlace). Si no es ninguno de los conocidos, no se sabe
     * donde empieza IP y no se puede analizar nada.                      */
    enlace = pcap_datalink(descr);
    fprintf(info, "Tipo de enlace: %s\n", pcap_datalink_val_to_name(enlace));
    if (!enlace_soportado(enlace)) {
        fprintf(stderr, "Tipo de enlace %s no soportado\n", pcap_datalink_val_to_name(enlace));
        pcap_close(descr);
        return 1;
    }

    double t0 = ahora();
    clock_t c0 = clock();
    if (pcap_loop(descr, -1, analizar_paquete, NULL) == PCAP_ERROR) {
        fprintf(stderr, "Error en pcap_loop: %s\n", pcap_geterr(descr));
    }

    liberar_flujos();          /* antes del resumen: informa de lo pendiente */
    /* BLOQUE 7: tiempo de proceso (lectura + filtro + analisis + salida
     * de las conexiones). En vivo es el tiempo que ha estado capturando.  */
    double seg = ahora() - t0;
    double cpu = (double)(clock() - c0) / CLOCKS_PER_SEC;
    struct pcap_stat ps = {0};
    int hay_stats = interfaz && pcap_stats(descr, &ps) == 0;
    emitir_servidores();       /* antes del resumen: cuenta el estado final de cada servidor */
    imprimir_resumen();
    fprintf(info, "  Rendimiento (filtro %s)\n", filtro_bpf ? "BPF" : "en el codigo");
    fprintf(info, "    paquetes en la sonda ....... %" PRIu64 "\n", est.total);
    fprintf(info, "    tiempo / CPU ............... %.3f s / %.3f s\n", seg, cpu);
    if (!interfaz && seg > 0)
        fprintf(info, "    velocidad .................. %.0f paquetes/s\n", est.total / seg);
    if (hay_stats)
        fprintf(info, "    recibidos / descartados .... %u / %u  (descartados por el nucleo)\n",
                ps.ps_recv, ps.ps_drop);
    fprintf(info, "-------------------------------------------------------\n");
    imprimir_resumen_pq();     /* BLOQUE 10: lo ultimo, para que quede a la vista */
    /* Linea para scripts (herramientas/medir_filtro.sh) */
    fprintf(stderr, "RENDIMIENTO filtro=%s puertos=%s paquetes=%" PRIu64
            " tiempo_s=%.6f cpu_s=%.6f recibidos=%u descartados=%u\n",
            filtro_bpf ? "bpf" : "codigo", texto_puertos, est.total, seg, cpu,
            hay_stats ? ps.ps_recv : 0, hay_stats ? ps.ps_drop : 0);
    liberar_servidores();
    pcap_close(descr);
    if (salida != stdout) fclose(salida);
    return 0;
}
