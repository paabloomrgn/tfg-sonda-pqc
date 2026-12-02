#!/usr/bin/env bash
# Bateria con OTROS grupos PQ: la sonda de Roberto solo prueba X25519MLKEM768
# y SecP256r1MLKEM768. Este script ofrece a cada dominio, de uno en uno, los
# demas grupos PQ que trae OpenSSL 3.5 (por defecto SecP384r1MLKEM1024 y
# ML-KEM puro 512/768/1024), con tcpdump capturando, y compara con la sonda
# pasiva igual que la bateria de Roberto (mismo formato de salida).
#
# Uso (desde ~/tfg):
#   herramientas/bateria_grupos.sh LISTA.txt NOMBRE ["GRUPOS"] [PARALELO]
#
# Genera:
#   trazas/reales/NOMBRE.pcap, medidas/NOMBRE_activa.txt, NOMBRE_pasiva.ndjson,
#   NOMBRE_comparacion.txt, NOMBRE_discrepancias.csv y NOMBRE_por_grupo.txt
set -uo pipefail

LISTA=${1:?Falta la lista de dominios}
NOMBRE=${2:?Falta el nombre de la medida}
GRUPOS=${3:-"SecP384r1MLKEM1024 MLKEM512 MLKEM768 MLKEM1024"}
PAR=${4:-20}
RAIZ=$(cd "$(dirname "$0")/.." && pwd)
IFAZ=${IFAZ:-eth0}
PCAP="$RAIZ/trazas/reales/$NOMBRE.pcap"
ACTIVA="$RAIZ/medidas/${NOMBRE}_activa.txt"
PASIVA="$RAIZ/medidas/${NOMBRE}_pasiva.ndjson"
mkdir -p "$RAIZ/trazas/reales" "$RAIZ/medidas"

openssl version
# Hace falta OpenSSL 3.5 o posterior: las versiones anteriores no traen ML-KEM
# y todas las pruebas saldrian "Not supported" por error.
openssl s_client -help 2>&1 | grep -q -- "-groups" &&
  openssl list -kem-algorithms 2>/dev/null | grep -qi "ML-KEM" ||
  { echo "Este OpenSSL no trae ML-KEM: hace falta la version 3.5 o posterior"; exit 1; }
mapfile -t DOMINIOS < <(grep -v '^\s*#' "$LISTA" | tr -d '\r' | awk 'NF {print $1}')
N=${#DOMINIOS[@]}
echo "Dominios: $N   grupos: $GRUPOS   conexiones a la vez: $PAR"

# Una prueba: ofrecer SOLO el grupo g (y solo TLS 1.3) al dominio d.
#   Supported      el servidor negocia g
#   Not supported  el servidor contesta pero no negocia g (Alert o cierre)
#   Error          no hay conexion (DNS, puerto cerrado, sin respuesta en 10 s)
probar() {
    local d=$1 g=$2 out rc
    out=$(timeout 10 openssl s_client -connect "$d:443" -servername "$d" -tls1_3 \
          -groups "$g" -brief </dev/null 2>&1); rc=$?
    if grep -q "Negotiated TLS1.3 group: $g" <<< "$out"; then
        echo "[0/0] $d | $g -> Supported"
    elif [ $rc = 124 ] || grep -qiE "getaddrinfo|not known|Connection refused|unreachable|No route|Connection timed out" <<< "$out"; then
        echo "[0/0] $d | $g -> Error"
    else
        echo "[0/0] $d | $g -> Not supported"
    fi
}
export -f probar

sudo -v
sudo tcpdump -i "$IFAZ" -s 0 -U -w "$PCAP" 'tcp port 443' 2>"$RAIZ/medidas/${NOMBRE}_tcpdump.log" &
TCPDUMP=$!
trap 'sudo kill -INT $TCPDUMP 2>/dev/null || true' EXIT
sleep 2

INICIO=$(date +%s)
: > "$ACTIVA"
for g in $GRUPOS; do
    echo "--- Grupo $g ($(( $(date +%s) - INICIO )) s)"
    printf '%s\n' "${DOMINIOS[@]}" | xargs -P "$PAR" -I{} bash -c 'probar "$1" "$2"' _ {} "$g" >> "$ACTIVA"
    echo "    aceptan $g: $(grep -c "| $g -> Supported" "$ACTIVA")"
done
echo "Sondeo activo terminado en $(( $(date +%s) - INICIO )) s"

sleep 3
sudo kill -INT $TCPDUMP; wait $TCPDUMP 2>/dev/null || true
trap - EXIT
sudo chown "$USER" "$PCAP"
ls -lh "$PCAP"

( cd "$RAIZ/sonda" && ./sonda -f "$PCAP" -o "$PASIVA" > "$RAIZ/medidas/${NOMBRE}_pasiva_resumen.txt" 2>&1 )
python3 "$RAIZ/herramientas/comparar_roberto.py" "$ACTIVA" "$PASIVA" \
    -o "$RAIZ/medidas/${NOMBRE}_discrepancias.csv" | tee "$RAIZ/medidas/${NOMBRE}_comparacion.txt"

echo
echo "Dominios que aceptan cada grupo:" | tee "$RAIZ/medidas/${NOMBRE}_por_grupo.txt"
for g in $GRUPOS; do
    printf "  %-20s %4s de %s\n" "$g" "$(grep -c "| $g -> Supported" "$ACTIVA")" "$N"
done | tee -a "$RAIZ/medidas/${NOMBRE}_por_grupo.txt"
