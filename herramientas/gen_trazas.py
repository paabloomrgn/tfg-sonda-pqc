#!/usr/bin/env python3
"""
gen_trazas.py - Genera trazas pcap de prueba para la sonda con Scapy.

TFG - Pablo Marugan Bastante - GITST, EPS-UAM

Los mensajes TLS se construyen byte a byte segun la RFC 8446, con las
longitudes reales de cada clave (X25519MLKEM768: 1216 B el cliente y
1120 B el servidor). No se cifra nada: la sonda solo lee ClientHello,
HelloRetryRequest y ServerHello, que van en claro.

Uso:
    python3 gen_trazas.py [directorio_salida] [n_conexiones_rendimiento]

Genera:
    casos_clasificacion.pcap      un caso por cada situacion de clasificacion
    casos_ipv6.pcap               los mismos casos sobre IPv6, uno de ellos
                                  con una cabecera de extension (hop-by-hop)
    casos_puertos.pcap            el mismo handshake en varios puertos de TLS
                                  implicito, mas trafico en claro (HTTP, SMTP)
    casos_rechazo.pcap            el servidor no contesta con ServerHello:
                                  Alert, FIN, RST o nada
    reensamblado_desordenado.pcap ClientHello en 3 segmentos, desordenado y
                                  con una retransmision
    rendimiento.pcap              muchas conexiones mezcladas, para medir
                                  la velocidad de la sonda frente a Scapy
    casos_starttls.pcap           SMTP, IMAP, POP3, FTP y PostgreSQL que pasan
                                  a TLS con STARTTLS, uno rechazado y uno que
                                  se queda en claro
    casos_quic.pcap               QUIC (UDP 443): PQ, clasico, HelloRetryRequest,
                                  rechazo con CONNECTION_CLOSE, sin respuesta,
                                  QUIC v2 e IPv6, mas ruido UDP (necesita el
                                  paquete de Python "cryptography")
"""
import os
import random
import struct
import sys

from scapy.all import IP, IPv6, IPv6ExtHdrHopByHop, TCP, UDP, Ether, Raw, conf, wrpcap

conf.verb = 0

# ---------------------------------------------------------------- grupos
GREASE = 0x3A3A
X25519, P256 = 0x001D, 0x0017
X25519MLKEM768 = 0x11EC
# longitud de la clave en el key_share (RFC 10024 y RFC 7748/8446)
LONG_CLIENTE = {X25519: 32, P256: 65, X25519MLKEM768: 1216, GREASE: 1}
LONG_SERVIDOR = {X25519: 32, P256: 65, X25519MLKEM768: 1120}

# random fijo que identifica un HelloRetryRequest (RFC 8446, 4.1.3)
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


# ------------------------------------------------- utilidades de formato
def u8(v): return struct.pack("!B", v)
def u16(v): return struct.pack("!H", v)
def u24(v): return struct.pack("!I", v)[1:]
def vec8(b): return u8(len(b)) + b          # longitud de 1 byte + datos
def vec16(b): return u16(len(b)) + b        # longitud de 2 bytes + datos
def ext(tipo, cuerpo): return u16(tipo) + vec16(cuerpo)
def aleatorio(n): return bytes(random.getrandbits(8) for _ in range(n))


# ------------------------------------------------------- mensajes TLS
def client_hello(sni, grupos, claves, tls13=True):
    """grupos -> supported_groups (lo que sabe); claves -> key_share (lo que manda)"""
    e = ext(0x0000, vec16(u8(0) + vec16(sni.encode())))                 # server_name
    e += ext(0x000A, vec16(b"".join(u16(g) for g in grupos)))           # supported_groups
    e += ext(0x000D, vec16(u16(0x0403) + u16(0x0804)))                  # signature_algorithms
    if tls13:
        e += ext(0x002B, vec8(u16(0x0304) + u16(0x0303)))               # supported_versions
        ks = b"".join(u16(g) + vec16(aleatorio(LONG_CLIENTE[g])) for g in claves)
        e += ext(0x0033, vec16(ks))                                      # key_share
    cuerpo = (u16(0x0303) + aleatorio(32) + vec8(aleatorio(32))
              + vec16(u16(0x1301) + u16(0x1302) + u16(0xC02F)) + vec8(b"\x00") + vec16(e))
    return u8(1) + u24(len(cuerpo)) + cuerpo


def server_hello(grupo, hrr=False, tls13=True, suite=0x1301):
    e = b""
    if tls13:
        e += ext(0x002B, u16(0x0304))
        # en un HRR, key_share lleva solo el grupo pedido; en un SH, grupo + clave
        e += ext(0x0033, u16(grupo) if hrr else u16(grupo) + vec16(aleatorio(LONG_SERVIDOR[grupo])))
    cuerpo = (u16(0x0303) + (HRR_RANDOM if hrr else aleatorio(32)) + vec8(aleatorio(32))
              + u16(suite) + u8(0) + (vec16(e) if e else b""))
    return u8(2) + u24(len(cuerpo)) + cuerpo


def certificado_falso(n=900):
    cuerpo = u24(n + 3) + u24(n) + aleatorio(n)
    return u8(11) + u24(len(cuerpo)) + cuerpo


def server_key_exchange(grupo):
    cuerpo = u8(3) + u16(grupo) + vec8(aleatorio(LONG_SERVIDOR[grupo])) + u16(0x0403) + vec16(aleatorio(72))
    return u8(12) + u24(len(cuerpo)) + cuerpo


def server_hello_done():
    return u8(14) + u24(0)


def registro(tipo, datos, version=0x0303):
    return u8(tipo) + u16(version) + vec16(datos)


# ------------------------------------------------------- conexion TCP
class Conexion:
    def __init__(self, ip_cliente, ip_servidor, puerto_cliente, puerto_servidor=443, mss=1460,
                 hop_by_hop=False):
        self.c, self.s = ip_cliente, ip_servidor
        self.ipv6 = ":" in ip_cliente
        self.hbh = hop_by_hop          # anadir una cabecera de extension IPv6
        self.pc, self.ps, self.mss = puerto_cliente, puerto_servidor, mss
        self.seq_c, self.seq_s = random.getrandbits(32), random.getrandbits(32)
        self.paquetes = []

    def _pkt(self, del_cliente, flags, seq, ack, datos=b""):
        src, dst = (self.c, self.s) if del_cliente else (self.s, self.c)
        if self.ipv6:
            ip = IPv6(src=src, dst=dst)
            if self.hbh:
                ip = ip / IPv6ExtHdrHopByHop()
        else:
            ip = IP(src=src, dst=dst)
        tcp = (TCP(sport=self.pc, dport=self.ps, flags=flags, seq=seq, ack=ack) if del_cliente
               else TCP(sport=self.ps, dport=self.pc, flags=flags, seq=seq, ack=ack))
        p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / ip / tcp
        return p / Raw(datos) if datos else p

    def handshake_tcp(self):
        self.paquetes += [self._pkt(True, "S", self.seq_c, 0),
                          self._pkt(False, "SA", self.seq_s, self.seq_c + 1)]
        self.seq_c += 1
        self.seq_s += 1
        self.paquetes.append(self._pkt(True, "A", self.seq_c, self.seq_s))

    def segmentos(self, del_cliente, datos):
        """Parte los datos en segmentos de como mucho mss bytes (sin anadirlos)"""
        seq = self.seq_c if del_cliente else self.seq_s
        ack = self.seq_s if del_cliente else self.seq_c
        trozos = [self._pkt(del_cliente, "PA", seq + i, ack, datos[i:i + self.mss])
                  for i in range(0, len(datos), self.mss)]
        if del_cliente:
            self.seq_c += len(datos)
        else:
            self.seq_s += len(datos)
        return trozos

    def enviar(self, del_cliente, datos):
        self.paquetes += self.segmentos(del_cliente, datos)

    def cerrar_servidor(self, rst=False):
        """El servidor corta sin mandar nada mas (FIN o RST)"""
        if rst:
            self.paquetes.append(self._pkt(False, "R", self.seq_s, self.seq_c))
        else:
            self.paquetes += [self._pkt(False, "FA", self.seq_s, self.seq_c),
                              self._pkt(True, "FA", self.seq_c, self.seq_s + 1)]

    def cerrar(self):
        self.paquetes += [self._pkt(True, "FA", self.seq_c, self.seq_s),
                          self._pkt(False, "FA", self.seq_s, self.seq_c + 1)]


# ------------------------------------------------------------ casos
def caso(n, sni, grupos, claves, elegido, hrr=False, servidor_tls12=False, mss=1460,
         ipv6=False, hop_by_hop=False, puerto=443):
    """Una conexion completa. n distingue IP y puerto del cliente."""
    if ipv6:   # 2001:db8::/32 es el prefijo reservado para documentacion
        cli, srv = f"2001:db8:c::{n:x}", f"2001:db8:5::{n % 200 + 1:x}"
    else:
        cli, srv = f"10.0.{n >> 8 & 255}.{n & 255}", f"198.51.100.{n % 200 + 1}"
    con = Conexion(cli, srv, 40000 + n % 20000, puerto_servidor=puerto, mss=mss, hop_by_hop=hop_by_hop)
    con.handshake_tcp()
    con.enviar(True, registro(0x16, client_hello(sni, grupos, claves), version=0x0301))
    if hrr:   # el servidor pide un grupo (X25519MLKEM768 si hrr=True); el cliente
              # repite el ClientHello con la clave de ese grupo
        pedido = X25519MLKEM768 if hrr is True else hrr
        con.enviar(False, registro(0x16, server_hello(pedido, hrr=True)) + registro(0x14, b"\x01"))
        con.enviar(True, registro(0x14, b"\x01")
                   + registro(0x16, client_hello(sni, grupos, [pedido])))
    if servidor_tls12:
        con.enviar(False, registro(0x16, server_hello(0, tls13=False, suite=0xC02F)
                                   + certificado_falso() + server_key_exchange(P256) + server_hello_done()))
    else:
        con.enviar(False, registro(0x16, server_hello(elegido)) + registro(0x14, b"\x01")
                   + registro(0x17, aleatorio(300)))
    con.cerrar()
    return con.paquetes


def caso_rechazo(n, sni, grupos, claves, respuesta, ipv6=False):
    """El servidor no contesta con un ServerHello. respuesta:
       ("alerta", codigo)  Alert fatal con ese codigo (40 = handshake_failure)
       ("fin",)            cierra con FIN sin mandar nada
       ("rst",)            cierra con RST
       ("nada",)           no contesta (la captura acaba antes)
       ("hrr", grupo)      HelloRetryRequest pidiendo ese grupo; el cliente
                           no manda el segundo ClientHello y cierra (como
                           una sonda activa que solo lee la primera respuesta)"""
    cli, srv = f"10.1.{n >> 8 & 255}.{n & 255}", f"203.0.113.{n % 200 + 1}"
    con = Conexion(cli, srv, 41000 + n, mss=1460)
    con.handshake_tcp()
    con.enviar(True, registro(0x16, client_hello(sni, grupos, claves), version=0x0301))
    if respuesta[0] == "alerta":
        con.enviar(False, registro(0x15, u8(2) + u8(respuesta[1])))
        con.cerrar_servidor()
    elif respuesta[0] == "fin":
        con.cerrar_servidor()
    elif respuesta[0] == "rst":
        con.cerrar_servidor(rst=True)
    elif respuesta[0] == "hrr":
        con.enviar(False, registro(0x16, server_hello(respuesta[1], hrr=True)))
        con.cerrar()
    return con.paquetes


# Veredicto esperado del servidor entre corchetes
CASOS_RECHAZO = [
    # El cliente solo ofrece PQ (como la sonda activa de Roberto)
    ("r1-alerta-solo-pq.es",   [X25519MLKEM768], [X25519MLKEM768], ("alerta", 40)),   # [inseguro]
    ("r2-fin-solo-pq.es",      [X25519MLKEM768], [X25519MLKEM768], ("fin",)),         # [inseguro]
    ("r3-rst-solo-pq.es",      [X25519MLKEM768], [X25519MLKEM768], ("rst",)),         # [inseguro]
    # El cliente tambien ofrece clasico: el fallo no dice nada de PQ
    ("r4-alerta-normal.es",    [X25519MLKEM768, X25519], [X25519MLKEM768, X25519], ("alerta", 112)),  # [indeterminado]
    ("r5-fin-normal.es",       [X25519MLKEM768, X25519], [X25519MLKEM768, X25519], ("fin",)),         # [indeterminado]
    # No contesta nada
    ("r6-sin-respuesta.es",    [X25519MLKEM768], [X25519MLKEM768], ("nada",)),        # [indeterminado]
    # HelloRetryRequest al que el cliente no sigue
    ("r7-hrr-pq-abandonado.es",      [X25519MLKEM768, X25519, P256], [X25519], ("hrr", X25519MLKEM768)),  # [fuerza_pq]
    ("r8-hrr-clasico-abandonado.es", [X25519MLKEM768, X25519, P256], [X25519MLKEM768, X25519], ("hrr", P256)),  # [inseguro]
]


CASOS = [
    # SNI                      sabe                              manda                  elige
    ("1-pq-elegido.es",       [GREASE, X25519MLKEM768, X25519, P256], [GREASE, X25519MLKEM768, X25519], X25519MLKEM768, {}),
    ("2-cliente-clasico.es",  [X25519, P256],                     [X25519],              X25519, {}),
    ("3-hrr-fuerza-pq.es",    [X25519MLKEM768, X25519, P256],     [X25519],              X25519MLKEM768, {"hrr": True}),
    ("4-rechaza-clave-pq.es", [X25519MLKEM768, X25519, P256],     [X25519MLKEM768, X25519], X25519, {}),
    ("5-no-fuerza-pq.es",     [X25519MLKEM768, X25519, P256],     [X25519],              X25519, {}),
    ("6-servidor-tls12.es",   [X25519MLKEM768, X25519, P256],     [X25519MLKEM768, X25519], X25519, {"servidor_tls12": True}),
    # Visto en trafico real (Microsoft): el cliente manda clave PQ y el
    # servidor pide un grupo clasico con HelloRetryRequest
    ("7-hrr-pide-clasico.es", [X25519MLKEM768, X25519, P256],     [X25519MLKEM768, X25519], P256, {"hrr": P256}),
]


def poner_tiempos(paquetes, t0=1793750400.0, paso=0.0002):
    """Marca de tiempo creciente en el ORDEN en que quedan los paquetes,
    como en una captura real (Scapy pone la hora de creacion)."""
    for i, p in enumerate(paquetes):
        p.time = t0 + i * paso
    return paquetes


def traza_casos():
    pk = []
    for i, (sni, sabe, manda, elige, op) in enumerate(CASOS, start=1):
        pk += caso(i, sni, sabe, manda, elige, **op)
    return poner_tiempos(pk)


def traza_casos_ipv6():
    """Los mismos casos sobre IPv6. El caso 1 lleva ademas una cabecera
    hop-by-hop, para comprobar que la sonda salta las extensiones."""
    pk = []
    for i, (sni, sabe, manda, elige, op) in enumerate(CASOS, start=1):
        pk += caso(i, sni, sabe, manda, elige, ipv6=True, hop_by_hop=(i == 1), **op)
    return poner_tiempos(pk)


def traza_casos_rechazo():
    pk = []
    for i, (sni, sabe, manda, resp) in enumerate(CASOS_RECHAZO, start=1):
        pk += caso_rechazo(i, sni, sabe, manda, resp)
    return poner_tiempos(pk)


# Puerto, servicio y que elige el servidor (todos con un cliente tipo Chrome)
CASOS_PUERTOS = [
    (443,  "https",        X25519MLKEM768),
    (465,  "smtps",        X25519),
    (993,  "imaps",        X25519),
    (995,  "pop3s",        X25519MLKEM768),
    (853,  "dns-over-tls", X25519MLKEM768),
    (8443, "https-alt",    X25519),
]


def texto_en_claro(n, puerto, cliente, servidor):
    """Una conexion TCP con datos que no son TLS (HTTP o SMTP)"""
    con = Conexion(f"10.2.0.{n}", f"192.0.2.{n}", 42000 + n, puerto_servidor=puerto)
    con.handshake_tcp()
    if servidor:                       # SMTP: el servidor habla primero
        con.enviar(False, servidor)
    con.enviar(True, cliente)
    con.cerrar()
    return con.paquetes


def traza_casos_puertos():
    pk = []
    for i, (puerto, servicio, elige) in enumerate(CASOS_PUERTOS, start=1):
        pk += caso(100 + i, f"p{puerto}-{servicio}.es", [GREASE, X25519MLKEM768, X25519, P256],
                   [GREASE, X25519MLKEM768, X25519], elige, puerto=puerto)
    pk += texto_en_claro(1, 80, b"GET / HTTP/1.1\r\nHost: ejemplo.es\r\n\r\n", None)
    pk += texto_en_claro(2, 25, b"EHLO cliente.es\r\n", b"220 correo.ejemplo.es ESMTP\r\n")
    return poner_tiempos(pk)


# ------------------------------------------------------------ STARTTLS
# (puerto, dialogo en claro, grupo que elige el servidor o None si no hay TLS)
# El dialogo es una lista de (del_cliente, bytes) en orden.
CASOS_STARTTLS = [
    (587, "smtp-pq", [(False, b"220 smtp.ejemplo.es ESMTP\r\n"),
                      (True, b"EHLO cliente.es\r\n"),
                      (False, b"250-smtp.ejemplo.es\r\n250-SIZE 35882577\r\n250-STARTTLS\r\n250 SMTPUTF8\r\n"),
                      (True, b"STARTTLS\r\n"),
                      (False, b"220 2.0.0 Ready to start TLS\r\n")], X25519MLKEM768),
    (25, "smtp-clasico", [(False, b"220-mx.ejemplo.es ESMTP\r\n220 sin spam\r\n"),
                          (True, b"EHLO cliente.es\r\n"),
                          (False, b"250-mx.ejemplo.es\r\n250 STARTTLS\r\n"),
                          (True, b"starttls\r\n"),
                          (False, b"220 Go ahead\r\n")], X25519),
    (143, "imap", [(False, b"* OK [CAPABILITY IMAP4rev1 STARTTLS] listo\r\n"),
                   (True, b"a1 CAPABILITY\r\n"),
                   (False, b"* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\na1 OK hecho\r\n"),
                   (True, b"a2 STARTTLS\r\n"),
                   (False, b"a2 OK Begin TLS negotiation now\r\n")], X25519MLKEM768),
    (110, "pop3", [(False, b"+OK POP3 listo\r\n"),
                   (True, b"CAPA\r\n"),
                   (False, b"+OK lista\r\nUSER\r\nSTLS\r\n.\r\n"),
                   (True, b"STLS\r\n"),
                   (False, b"+OK Begin TLS\r\n")], X25519),
    (21, "ftp", [(False, b"220 FTP listo\r\n"),
                 (True, b"AUTH TLS\r\n"),
                 (False, b"234 AUTH TLS ok\r\n")], X25519MLKEM768),
    (5432, "postgresql", [(True, bytes.fromhex("0000000804d2162f")),
                          (False, b"S")], X25519MLKEM768),
    (25, "smtp-rechaza", [(False, b"220 mx2.ejemplo.es ESMTP\r\n"),
                          (True, b"EHLO cliente.es\r\n"),
                          (False, b"250-mx2.ejemplo.es\r\n250 STARTTLS\r\n"),
                          (True, b"STARTTLS\r\n"),
                          (False, b"454 4.7.0 TLS not available\r\n"),
                          (True, b"QUIT\r\n")], None),
    (25, "smtp-en-claro", [(False, b"220 mx3.ejemplo.es ESMTP\r\n"),
                           (True, b"HELO cliente.es\r\n"),
                           (False, b"250 ok\r\n"),
                           (True, b"MAIL FROM:<a@cliente.es>\r\n"),
                           (False, b"250 ok\r\n"),
                           (True, b"QUIT\r\n")], None),
]


def caso_starttls(n, puerto, nombre, dialogo, elegido):
    """Conexion que empieza en claro y, si elegido no es None, sigue con el
    mismo handshake TLS de siempre (ClientHello con X25519MLKEM768)."""
    con = Conexion(f"10.3.0.{n}", f"192.0.2.{100 + n}", 43000 + n, puerto_servidor=puerto, mss=700)
    con.handshake_tcp()
    for del_cliente, datos in dialogo:
        con.enviar(del_cliente, datos)
    if elegido is not None:     # ClientHello de ~1,7 KB: va en 3 segmentos (mss 700)
        con.enviar(True, registro(0x16, client_hello(f"{nombre}.ejemplo.es",
                                                     [GREASE, X25519MLKEM768, X25519, P256],
                                                     [GREASE, X25519MLKEM768, X25519]), version=0x0301))
        con.enviar(False, registro(0x16, server_hello(elegido)) + registro(0x14, b"\x01")
                   + registro(0x17, aleatorio(300)))
    con.cerrar()
    return con.paquetes


def traza_casos_starttls():
    pk = []
    for i, (puerto, nombre, dialogo, elegido) in enumerate(CASOS_STARTTLS, start=1):
        pk += caso_starttls(i, puerto, nombre, dialogo, elegido)
    return poner_tiempos(pk)



# ------------------------------------------------------------ QUIC
# Paquetes Initial cifrados como dice el RFC 9001 (claves a partir del
# DCID del cliente). Comprobado con los vectores del Apendice A del RFC.
def _quic():
    global hmac, hashlib, Cipher, algorithms, modes, AESGCM
    import hmac, hashlib
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import hmac, hashlib, struct, os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SAL = {1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
       0x6b3343cf: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")}

def expand_label(secret, label, length):
    full = b"tls13 " + label.encode()
    info = struct.pack("!HB", length, len(full)) + full + b"\x00"
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:length]

def claves(dcid, version=1):
    ini = hmac.new(SAL[version], dcid, hashlib.sha256).digest()
    v2 = version != 1
    out = {}
    for lado, et in (("c", "client in"), ("s", "server in")):
        sec = expand_label(ini, et, 32)
        out[lado] = (expand_label(sec, "quicv2 key" if v2 else "quic key", 16),
                     expand_label(sec, "quicv2 iv" if v2 else "quic iv", 12),
                     expand_label(sec, "quicv2 hp" if v2 else "quic hp", 16))
    return out

def varint(v):
    if v < 64: return bytes([v])
    if v < 16384: return struct.pack("!H", v | 0x4000)
    return struct.pack("!I", v | 0x80000000)

def crypto(offset, data): return b"\x06" + varint(offset) + varint(len(data)) + data

def initial(key, dcid, scid, pn, frames, version=1, pad_to=None, token=b""):
    tipo = 0 if version == 1 else 1
    pnl = 2
    b0 = 0xC0 | (tipo << 4) | (pnl - 1)
    payload = frames
    hdr_wo_len = bytes([b0]) + struct.pack("!I", version) + bytes([len(dcid)]) + dcid + \
                 bytes([len(scid)]) + scid + varint(len(token)) + token
    if pad_to:   # rellenar con PADDING para que el datagrama mida pad_to
        falta = pad_to - (len(hdr_wo_len) + 2 + pnl + len(payload) + 16)
        if falta > 0: payload += b"\x00" * falta
    length = pnl + len(payload) + 16
    hdr = hdr_wo_len + struct.pack("!H", 0x4000 | length) + struct.pack("!H", pn)
    k, iv, hp = key
    nonce = bytes(a ^ b for a, b in zip(iv, (b"\x00" * 8 + struct.pack("!I", pn))))
    ct = AESGCM(k).encrypt(nonce, payload, hdr)
    pkt = bytearray(hdr + ct)
    pn_off = len(hdr) - pnl
    sample = bytes(pkt[pn_off + 4: pn_off + 20])
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    pkt[0] ^= mask[0] & 0x0f
    for i in range(pnl): pkt[pn_off + i] ^= mask[1 + i]
    return bytes(pkt)



def _udp(cli, srv, pc, ps, del_cliente, datos):
    ip6 = ":" in cli
    src, dst = (cli, srv) if del_cliente else (srv, cli)
    ip = IPv6(src=src, dst=dst) if ip6 else IP(src=src, dst=dst)
    udp = UDP(sport=pc, dport=ps) if del_cliente else UDP(sport=ps, dport=pc)
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / ip / udp / Raw(datos)


def _handshake_falso(dcid, scid, version=1):
    """Paquete Handshake (no se puede descifrar sin las claves del handshake)"""
    tipo = 2 if version == 1 else 3
    cuerpo = aleatorio(200)
    return (bytes([0xC0 | tipo << 4 | 1]) + struct.pack("!I", version) + bytes([len(dcid)]) + dcid
            + bytes([len(scid)]) + scid + struct.pack("!H", 0x4000 | len(cuerpo)) + cuerpo)


def caso_quic(n, sni, claves_cli, respuesta, version=1, ipv6=False):
    """respuesta: ("elige", grupo) | ("hrr", grupo) | ("cierre", alerta) | ("nada",)"""
    cli, srv = ((f"2001:db8:9::{n:x}", f"2001:db8:a::{n:x}") if ipv6
                else (f"10.4.0.{n}", f"192.0.2.{150 + n}"))
    pc, ps = 50000 + n, 443
    dcid, scid_c, scid_s = aleatorio(8), aleatorio(8), aleatorio(8)
    k = claves(dcid, version)
    grupos = [GREASE, X25519MLKEM768, X25519, P256]
    ch = client_hello(sni, grupos, claves_cli)
    # Como Chrome ("chaos protection"): el ClientHello en trozos, en desorden,
    # repartidos en dos datagramas de 1250 bytes con PING en medio.
    trozos = [(o, ch[o:o + 300]) for o in range(0, len(ch), 300)]
    random.shuffle(trozos)
    mitad = len(trozos) // 2
    pk = []
    for pn, parte in enumerate((trozos[:mitad], trozos[mitad:])):
        frames = b"".join(crypto(o, d) + b"\x01" for o, d in parte)
        pk.append(_udp(cli, srv, pc, ps, True, initial(k["c"], dcid, scid_c, pn, frames, version, 1250)))
    pn_s = 0
    ack = b"\x02\x01\x00\x00\x01"     # ACK de los paquetes 0-1
    if respuesta[0] == "hrr":
        hrr = server_hello(respuesta[1], hrr=True)
        pk.append(_udp(cli, srv, pc, ps, False, initial(k["s"], scid_c, scid_s, pn_s, ack + crypto(0, hrr), version)))
        pn_s += 1
        ch2 = client_hello(sni, grupos, [respuesta[1]])
        # El segundo ClientHello sigue en el mismo flujo CRYPTO (offset = len del 1o)
        # y va al DCID que eligio el servidor, pero con las claves del DCID original.
        pk.append(_udp(cli, srv, pc, ps, True, initial(k["c"], scid_s, scid_c, 2, crypto(len(ch), ch2), version, 1250)))
        sh = server_hello(respuesta[1])
        pk.append(_udp(cli, srv, pc, ps, False, initial(k["s"], scid_c, scid_s, pn_s, crypto(len(hrr), sh), version)
                       + _handshake_falso(scid_c, scid_s, version)))
    elif respuesta[0] == "elige":
        sh = server_hello(respuesta[1])
        pk.append(_udp(cli, srv, pc, ps, False, initial(k["s"], scid_c, scid_s, pn_s, ack + crypto(0, sh), version)
                       + _handshake_falso(scid_c, scid_s, version)))
    elif respuesta[0] == "cierre":     # CONNECTION_CLOSE con error 0x100 + alerta TLS
        cc = b"\x1c" + varint(0x100 + respuesta[1]) + b"\x06" + varint(0)
        pk.append(_udp(cli, srv, pc, ps, False, initial(k["s"], scid_c, scid_s, pn_s, ack + cc, version)))
    if respuesta[0] in ("elige", "hrr"):    # algo de trafico ya cifrado (cabecera corta)
        for i in range(3):
            pk.append(_udp(cli, srv, pc, ps, i % 2 == 0, bytes([0x40 | 1]) + scid_s + aleatorio(100)))
    return pk


def traza_casos_quic():
    _quic()
    pk = []
    pk += caso_quic(1, "q1-pq.ejemplo.es", [GREASE, X25519MLKEM768, X25519], ("elige", X25519MLKEM768))
    pk += caso_quic(2, "q2-clasico.ejemplo.es", [GREASE, X25519], ("elige", X25519))
    pk += caso_quic(3, "q3-hrr.ejemplo.es", [GREASE, X25519], ("hrr", X25519MLKEM768))
    pk += caso_quic(4, "q4-rechaza.ejemplo.es", [GREASE, X25519MLKEM768, X25519], ("cierre", 40))
    pk += caso_quic(5, "q5-sin-respuesta.ejemplo.es", [GREASE, X25519MLKEM768, X25519], ("nada",))
    pk += caso_quic(6, "q6-quic-v2.ejemplo.es", [GREASE, X25519MLKEM768, X25519], ("elige", X25519MLKEM768),
                    version=0x6b3343cf)
    pk += caso_quic(7, "q7-ipv6.ejemplo.es", [GREASE, X25519MLKEM768, X25519], ("elige", X25519MLKEM768),
                    ipv6=True)
    pk.append(_udp("10.4.0.99", "192.0.2.99", 50099, 443, True, aleatorio(300)))   # UDP 443 que no es QUIC
    return poner_tiempos(pk)


def traza_desordenada():
    con = Conexion("10.0.0.2", "104.16.123.96", 51515, mss=600)
    con.handshake_tcp()
    ch = registro(0x16, client_hello("pq.ejemplo.es", [GREASE, X25519MLKEM768, X25519, P256],
                                     [GREASE, X25519MLKEM768, X25519]), version=0x0301)
    s = con.segmentos(True, ch)                      # 3 segmentos de 600, 600 y 212 B
    con.paquetes += [s[0], s[0].copy(), s[2], s[1]]  # 1, 1 repetido, 3, 2
    con.enviar(False, registro(0x16, server_hello(X25519MLKEM768)) + registro(0x14, b"\x01"))
    con.cerrar()
    return poner_tiempos(con.paquetes)


def traza_rendimiento(n):
    pk = []
    for i in range(n):
        sni, sabe, manda, elige, op = CASOS[i % len(CASOS)]
        pk += caso(100 + i, sni, sabe, manda, elige, **op)
    return poner_tiempos(pk, paso=0.00005)


def main():
    salida = sys.argv[1] if len(sys.argv) > 1 else "."
    n_rend = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
    os.makedirs(salida, exist_ok=True)
    random.seed(2026)   # mismas trazas en cada ejecucion

    for nombre, pk in [("casos_clasificacion.pcap", traza_casos()),
                       ("casos_ipv6.pcap", traza_casos_ipv6()),
                       ("casos_rechazo.pcap", traza_casos_rechazo()),
                       ("casos_puertos.pcap", traza_casos_puertos()),
                       ("reensamblado_desordenado.pcap", traza_desordenada()),
                       ("rendimiento.pcap", traza_rendimiento(n_rend)),
                       ("casos_starttls.pcap", traza_casos_starttls()),     # al final: no cambian
                       ("casos_quic.pcap", traza_casos_quic())]:            # las demas
        ruta = os.path.join(salida, nombre)
        wrpcap(ruta, pk)
        print(f"{ruta}: {len(pk)} paquetes")


if __name__ == "__main__":
    main()
