#!/usr/bin/env python3
"""Compara, conexion a conexion, lo que la sonda ve en una traza con
STARTTLS con lo que ve tshark (Wireshark), que tiene sus propios
disectores de SMTP, IMAP, POP3, FTP y PostgreSQL.

Para cada conexion TCP se comparan:
  - si paso a TLS (la sonda la clasifica / tshark ve un ServerHello)
  - el grupo que eligio el servidor (key_share del ServerHello)
  - si hubo HelloRetryRequest

Uso (desde la raiz del repositorio; hace falta tshark):
  python3 herramientas/comparar_starttls_tshark.py trazas/casos_starttls.pcap

Sale con codigo 0 si todas las conexiones coinciden.
"""
import json
import os
import subprocess
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SONDA = os.path.join(RAIZ, "sonda", "sonda")
# HelloRetryRequest: random fijo del RFC 8446, 4.1.3
HRR = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
# tshark no sabe que 21 y 5432 llevan TLS tras la orden: se le dice
DECODE = ["-d", "tcp.port==21,ftp", "-d", "tcp.port==5432,pgsql"]


def sonda(traza):
    r = subprocess.run([SONDA, "-f", os.path.abspath(traza), "-p", "starttls"],
                       cwd=os.path.dirname(SONDA), capture_output=True, text=True)
    con = {}
    tabla = {}
    for l in r.stdout.splitlines():
        d = json.loads(l)
        if d.get("type") != "connection":
            continue
        con[(d["client_port"], d["server_port"])] = d
    # nombre -> codigo, de la propia tabla de la sonda
    with open(os.path.join(RAIZ, "sonda", "grupos_pqc.csv")) as f:
        for linea in f:
            c = linea.strip().split(",")
            if len(c) > 3 and not linea.startswith(("#", "id_hex")):
                tabla[c[2]] = int(c[0], 16)
    return con, tabla


def tshark(traza):
    """(puerto cliente, puerto servidor) -> {"grupo": int|None, "hrr": bool, "proto": str}"""
    campos = ["tcp.dstport", "tcp.srcport", "tls.handshake.random",
              "tls.handshake.extensions_key_share_group", "_ws.col.Protocol"]
    r = subprocess.run(["tshark", "-r", traza, *DECODE, "-Y", "tls.handshake.type==2",
                        "-T", "fields", "-E", "separator=;", *sum([["-e", c] for c in campos], [])],
                       capture_output=True, text=True)
    vistas = {}
    for l in r.stdout.splitlines():
        cp, sp, rnd, grupo, _ = (l.split(";") + [""] * 5)[:5]
        clave = (int(cp), int(sp))
        v = vistas.setdefault(clave, {"grupo": None, "hrr": False})
        if rnd.replace(":", "").lower() == HRR:
            v["hrr"] = True
        elif grupo:
            v["grupo"] = int(grupo.split(",")[0], 0)
    # orden STARTTLS en claro, segun los disectores de tshark (tshark corta
    # la orden SMTP a 4 letras: "STAR"; se busca sin distinguir mayusculas)
    r = subprocess.run(["tshark", "-r", traza, *DECODE, "-Y",
                        "smtp.req.command matches \"(?i)^star\" || imap.request.command == \"STARTTLS\" || "
                        "pop.request.command == \"STLS\" || ftp.request.command == \"AUTH\" || pgsql.type == \"SSL request\"",
                        "-T", "fields", "-e", "tcp.srcport", "-e", "tcp.dstport", "-e", "_ws.col.Protocol"],
                       capture_output=True, text=True)
    ordenes = {}
    for l in r.stdout.splitlines():
        cp, sp, proto = l.split("\t")
        ordenes[(int(cp), int(sp))] = proto.lower()
    return vistas, ordenes


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    traza = sys.argv[1]
    con, tabla = sonda(traza)
    vistas, ordenes = tshark(traza)
    claves = sorted(set(con) | set(vistas) | set(ordenes), key=lambda k: k[1])
    print(f"{'servidor':>8}  {'orden (tshark)':15} {'sonda: grupo':18} {'HRR':4} "
          f"{'tshark: grupo':18} {'HRR':4} coincide")
    iguales = 0
    for k in claves:
        s, t = con.get(k), vistas.get(k)
        g_s = tabla.get(s["group"]) if s and s["group"] else None
        h_s = bool(s and s["hrr"])
        g_t = t["grupo"] if t else None
        h_t = bool(t and t["hrr"])
        ok = (s is None) == (t is None) and g_s == g_t and h_s == h_t
        iguales += ok
        nombre = lambda g: "-" if g is None else next((n for n, c in tabla.items() if c == g), f"0x{g:04X}")
        print(f"{k[1]:>8}  {ordenes.get(k, '-'):15} {nombre(g_s) if s else 'sin TLS':18} "
              f"{'si' if h_s else 'no':4} {nombre(g_t) if t else 'sin TLS':18} {'si' if h_t else 'no':4} "
              f"{'SI' if ok else 'NO'}")
    print(f"\nCoinciden {iguales}/{len(claves)} conexiones")
    sys.exit(0 if iguales == len(claves) else 1)


if __name__ == "__main__":
    main()
