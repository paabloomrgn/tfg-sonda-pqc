#!/usr/bin/env python3
"""Compara las conexiones QUIC que ve la sonda con las que descifra tshark.

tshark tiene su propia implementacion de QUIC: descifra los Initial con las
mismas claves publicas (RFC 9001) y decodifica ClientHello y ServerHello.
Para cada conexion (IP y puerto de cliente y servidor) se compara:
  - el SNI del ClientHello
  - el grupo que elige el servidor en el ServerHello (tras un posible HRR)

Uso:
    python3 comparar_quic_tshark.py captura.pcapng [ruta_a_la_sonda]
"""
import collections
import json
import os
import subprocess
import sys

CAMPOS = ["ip.src", "ipv6.src", "udp.srcport", "ip.dst", "ipv6.dst", "udp.dstport",
          "tls.handshake.type", "tls.handshake.extensions_server_name",
          "tls.handshake.extensions_key_share_group",
          "tls.handshake.extensions_key_share_selected_group"]


def con_tshark(traza):
    cmd = ["tshark", "-r", traza, "-Y", "quic && (tls.handshake.type == 1 || tls.handshake.type == 2)",
           "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a", "-E", "aggregator=,"]
    for c in CAMPOS:
        cmd += ["-e", c]
    salida = subprocess.run(cmd, capture_output=True, text=True).stdout
    con = {}
    for linea in salida.splitlines():
        v = dict(zip(CAMPOS, linea.split("\t") + [""] * len(CAMPOS)))
        src = v["ip.src"] or v["ipv6.src"]
        dst = v["ip.dst"] or v["ipv6.dst"]
        tipos = v["tls.handshake.type"].split(",")
        sport, dport = int(v["udp.srcport"].split(",")[0]), int(v["udp.dstport"].split(",")[0])
        if "1" in tipos:                      # ClientHello: del cliente al servidor
            k = (src, sport, dst, dport)
            c = con.setdefault(k, {"sni": None, "grupo": None, "hrr": False})
            if v["tls.handshake.extensions_server_name"]:
                c["sni"] = v["tls.handshake.extensions_server_name"].split(",")[0]
        if "2" in tipos:                      # ServerHello o HelloRetryRequest
            k = (dst, dport, src, sport)
            c = con.setdefault(k, {"sni": None, "grupo": None, "hrr": False})
            if v["tls.handshake.extensions_key_share_selected_group"]:
                c["hrr"] = True               # HRR: elige grupo pero aun no hay clave
            elif v["tls.handshake.extensions_key_share_group"]:
                c["grupo"] = int(v["tls.handshake.extensions_key_share_group"].split(",")[-1])
    return con


def con_sonda(traza, sonda):
    cwd = os.path.dirname(os.path.abspath(sonda))
    r = subprocess.run([os.path.abspath(sonda), "-f", os.path.abspath(traza), "-p", "443"],
                       capture_output=True, text=True, cwd=cwd)
    con = {}
    for linea in r.stdout.splitlines():
        j = json.loads(linea)
        if j.get("type") != "connection" or j.get("transport") != "quic":
            continue
        k = (j["client_ip"], j["client_port"], j["server_ip"], j["server_port"])
        con[k] = {"sni": j.get("server_name"),
                  "grupo": int(j["group_id"], 16) if j.get("group_id") else None,
                  "hrr": j.get("hrr"), "estado": j.get("connection_status")}
    return con


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    traza = sys.argv[1]
    sonda = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "..", "sonda", "sonda")
    t, s = con_tshark(traza), con_sonda(traza, sonda)
    claves = sorted(set(t) | set(s), key=str)
    cuenta = collections.Counter()
    distintas = []
    for k in claves:
        a, b = t.get(k), s.get(k)
        if a is None:
            cuenta["solo sonda"] += 1; distintas.append((k, "solo la sonda", b)); continue
        if b is None:
            cuenta["solo tshark"] += 1; distintas.append((k, "solo tshark", a)); continue
        if a["sni"] == b["sni"] and a["grupo"] == b["grupo"]:
            cuenta["coinciden"] += 1
            cuenta["con PQ" if b["grupo"] in (0x11EC, 0x11EB, 0x11ED, 0x0200, 0x0201, 0x0202, 0x6399)
                   else ("sin ServerHello" if b["grupo"] is None else "clasico")] += 1
        else:
            cuenta["distintas"] += 1; distintas.append((k, "tshark " + str(a), b))
    total = len(claves)
    print(f"Conexiones QUIC: tshark {len(t)}, sonda {len(s)}")
    print(f"Coinciden (SNI y grupo elegido): {cuenta['coinciden']}/{total}")
    print(f"  de ellas: con PQ {cuenta['con PQ']}, clasico {cuenta['clasico']}, "
          f"sin ServerHello {cuenta['sin ServerHello']}")
    for k, que, b in distintas[:20]:
        print(f"  {k[0]}:{k[1]} -> {k[2]}:{k[3]}  {que}  sonda: {b}")


if __name__ == "__main__":
    main()
