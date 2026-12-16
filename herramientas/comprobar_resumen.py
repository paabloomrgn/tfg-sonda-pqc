#!/usr/bin/env python3
"""Comprueba que el resumen final de la sonda (BLOQUE 10, al estilo de
TLScensus) cuadra con la salida JSON de la misma ejecucion.

El resumen se calcula con sus propios contadores, mientras se analiza; el
JSON es una linea por conexion y por servidor. Si los dos cuentan lo mismo,
cada contador del resumen tiene que ser igual a contar a mano las lineas
del JSON. Se comparan todos los apartados:

  - handshakes y conexiones con ServerHello
  - estado PQ (los 5 de TLScensus) y clasificacion de la conexion
  - por protocolo (TLS sobre TCP, STARTTLS, QUIC)
  - version negociada y grupos negociados
  - ofertas PQ rechazadas (clave PQ del cliente -> grupo elegido, HRR)
  - clientes (por conexion) y servidores (estado final, por servidor)

Uso (desde la raiz del repositorio):
  python3 herramientas/comprobar_resumen.py [-p PUERTOS] traza1.pcap [traza2.pcap ...]

Sale con codigo 0 si todo cuadra y 1 si algo no.
"""
import argparse
import collections
import json
import os
import re
import subprocess
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SONDA = os.environ.get("SONDA", os.path.join(RAIZ, "sonda", "sonda"))  # SONDA=... para probar otra
CLASES_PQ = {"pq", "hibrido", "hibrido_obsoleto", "experimental"}

ESTADOS = ["post_quantum", "offered_not_selected", "advertised_only", "classical", "unknown"]
CONEXIONES = ["segura", "insegura", "rechazada", "incompleta", "sin_respuesta"]
CLIENTES = {"seguro": "seguro", "potencialm. inseguro": "potencialmente_inseguro", "inseguro": "inseguro"}
SERVIDORES = {"seguro": "seguro", "potencialm. inseguro": "potencialmente_inseguro",
              "inseguro": "inseguro", "indeterminado": "indeterminado"}
PROTOS = {"TLS sobre TCP": "tls", "STARTTLS": "starttls", "QUIC": "quic"}
VERSIONES = {"TLS 1.3": "TLS 1.3", "TLS 1.2": "TLS 1.2", "TLS 1.1 o anterior": "anterior"}


def ejecutar(traza, puertos):
    """Ejecuta la sonda desde sonda/ (alli esta grupos_pqc.csv)."""
    r = subprocess.run([SONDA, "-f", os.path.abspath(traza), "-p", puertos],
                       cwd=os.path.dirname(SONDA), capture_output=True, text=True)
    lineas = [json.loads(l) for l in r.stdout.splitlines() if l.strip()]
    return lineas, r.stderr


def leer_resumen(texto):
    """Pasa el bloque "Resumen PQ" a diccionarios por apartado."""
    if "=== Resumen PQ" not in texto:
        raise SystemExit("La sonda no imprime el Resumen PQ: falta el BLOQUE 10?")
    bloque = texto.split("=== Resumen PQ", 1)[1]
    res = {"apartados": collections.defaultdict(dict), "rechazos": collections.Counter()}
    m = re.search(r"Handshakes TLS \.+ (\d+)\s+\((\d+) con respuesta", bloque)
    res["handshakes"], res["con_sh"] = int(m.group(1)), int(m.group(2))
    apartado = None
    for l in bloque.splitlines():
        if re.match(r"^[A-Z]", l):                  # cabecera de apartado
            apartado = l.split(" (")[0].strip()
            continue
        if apartado is None or not l.startswith("  "):
            continue
        if apartado.startswith("OFERTAS PQ RECHAZADAS"):
            m = re.match(r"^  (.+?) -> (.+?)(  \(con HelloRetryRequest\))?  x(\d+)$", l)
            if m:
                a = None if m.group(2).startswith("sin grupo") else m.group(2)
                res["rechazos"][(m.group(1), a, bool(m.group(3)))] = int(m.group(4))
            continue
        if apartado.startswith("POR PROTOCOLO"):
            m = re.match(r"^  (.+?)\s{2,}(\d+)\s+(\d+)\s+(\d+)", l)
            if m:
                res["apartados"][apartado][m.group(1)] = tuple(int(x) for x in m.group(2, 3, 4))
            continue
        m = re.match(r"^  (.+?)\s{2,}(\d+)", l)
        if m:
            res["apartados"][apartado][m.group(1).strip()] = int(m.group(2))
    return res


def contar_json(lineas):
    """Lo mismo que el resumen, pero contando las lineas del JSON."""
    con = [l for l in lineas if l.get("type") == "connection"]
    srv = [l for l in lineas if l.get("type") == "server"]
    c = {
        "handshakes": len(con),
        "con_sh": sum(1 for l in con if l["pq_status"] != "unknown"),
        "estado": collections.Counter(l["pq_status"] for l in con),
        "conexion": collections.Counter(l["connection_status"] for l in con),
        "cliente": collections.Counter(l["client_status"] for l in con),
        "servidor": collections.Counter(l["server_status"] for l in srv),
        "n_servidores": len(srv),
        "version": collections.Counter(), "grupo": collections.Counter(),
        "sin_grupo": 0, "proto": collections.defaultdict(lambda: [0, 0, 0]),
        "rechazos": collections.Counter(),
    }
    for l in con:
        p = "quic" if l["transport"] == "quic" else "starttls" if l.get("starttls") else "tls"
        sh = l["pq_status"] != "unknown"
        c["proto"][p][0] += 1
        c["proto"][p][1] += sh
        c["proto"][p][2] += l["pq_status"] == "post_quantum"
        if not sh:
            continue
        v = l["version"] if l["version"] in ("TLS 1.3", "TLS 1.2") else "anterior"
        c["version"][v] += 1
        if l["group"]:
            c["grupo"][l["group"]] += 1
        else:
            c["sin_grupo"] += 1
        if l["pq_status"] == "offered_not_selected":
            de = next((k["group"] for k in l["key_shares"] if k["class"] in CLASES_PQ), "?")
            c["rechazos"][(de, l["group"], bool(l["hrr"]))] += 1
    return c


def comparar(nombre, resumen, cuenta):
    """Lista de (comprobacion, valor del resumen, valor del JSON)."""
    a = resumen["apartados"]
    filas = [("handshakes", resumen["handshakes"], cuenta["handshakes"]),
             ("con ServerHello", resumen["con_sh"], cuenta["con_sh"])]
    est = next(v for k, v in a.items() if k.startswith("ESTADO PQ"))
    for e in ESTADOS:
        filas.append((f"estado {e}", est.get(e, 0), cuenta["estado"][e]))
    cnx = next(v for k, v in a.items() if k.startswith("CONEXIONES"))
    for e in CONEXIONES:
        filas.append((f"conexion {e}", cnx.get(e, 0), cuenta["conexion"][e]))
    pro = next((v for k, v in a.items() if k.startswith("POR PROTOCOLO")), {})
    for texto, clave in PROTOS.items():
        filas.append((f"protocolo {clave}", pro.get(texto, (0, 0, 0)), tuple(cuenta["proto"].get(clave, (0, 0, 0)))))
    ver = next((v for k, v in a.items() if k.startswith("VERSION")), {})
    for texto, clave in VERSIONES.items():
        filas.append((f"version {clave}", ver.get(texto, 0), cuenta["version"][clave]))
    gru = dict(next((v for k, v in a.items() if k.startswith("GRUPOS")), {}))
    sin = gru.pop("(ninguno)", 0)
    filas.append(("grupos negociados", dict(sorted(gru.items())), dict(sorted(cuenta["grupo"].items()))))
    filas.append(("sin grupo (TLS 1.2 RSA/DHE)", sin, cuenta["sin_grupo"]))
    filas.append(("ofertas PQ rechazadas", dict(resumen["rechazos"]), dict(cuenta["rechazos"])))
    cli = next(v for k, v in a.items() if k.startswith("CLIENTES"))
    for texto, clave in CLIENTES.items():
        filas.append((f"cliente {clave}", cli.get(texto, 0), cuenta["cliente"][clave]))
    srv = next(v for k, v in a.items() if k.startswith("SERVIDORES"))
    for texto, clave in SERVIDORES.items():
        filas.append((f"servidor {clave}", srv.get(texto, 0), cuenta["servidor"][clave]))
    return filas


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-p", default="all", help="puertos para la sonda (por defecto all)")
    ap.add_argument("trazas", nargs="+")
    args = ap.parse_args()

    total_ok = total = 0
    fallos = []
    print(f"{'traza':32} {'conexiones':>10} {'servidores':>10} {'comprobaciones':>15}")
    for t in args.trazas:
        lineas, err = ejecutar(t, args.p)
        filas = comparar(t, leer_resumen(err), contar_json(lineas))
        ok = sum(1 for _, r, j in filas if r == j)
        total_ok += ok
        total += len(filas)
        n_con = sum(1 for l in lineas if l.get("type") == "connection")
        n_srv = sum(1 for l in lineas if l.get("type") == "server")
        print(f"{os.path.basename(t):32} {n_con:>10} {n_srv:>10} {ok:>8}/{len(filas):<3} "
              f"{'OK' if ok == len(filas) else 'FALLO'}")
        fallos += [(os.path.basename(t), *f) for f in filas if f[1] != f[2]]
    print(f"\nTotal: {total_ok}/{total} comprobaciones iguales entre el resumen y el JSON")
    for t, que, r, j in fallos:
        print(f"  DISTINTO en {t}: {que}: resumen={r} json={j}")
    sys.exit(0 if not fallos else 1)


if __name__ == "__main__":
    main()
