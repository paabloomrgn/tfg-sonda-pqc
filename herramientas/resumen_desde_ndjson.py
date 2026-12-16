#!/usr/bin/env python3
"""Calcula el Resumen PQ (el del BLOQUE 10 de la sonda) a partir de un
fichero NDJSON ya guardado en medidas/, sin volver a pasar la traza.

Sirve para las medidas anteriores al BLOQUE 10 (la clasificacion de cada
conexion no ha cambiado). Usa el mismo recuento que comprobar_resumen.py,
que ya comprueba que cuadra con lo que imprime la sonda.

Uso:  python3 herramientas/resumen_desde_ndjson.py medidas/FICHERO.ndjson
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from comprobar_resumen import contar_json, ESTADOS, CONEXIONES  # noqa: E402


def pct(n, base):
    return f"{n:7d}  {100.0 * n / base:5.1f} %" if base else f"{n:7d}         "


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    lineas = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
    c = contar_json(lineas)
    n, sh = c["handshakes"], c["con_sh"]
    print(f"Resumen PQ calculado desde {os.path.basename(sys.argv[1])}")
    print(f"Handshakes TLS ....... {n}  ({sh} con respuesta del servidor)")
    if sh:
        print(f"Preparacion PQ ....... {100.0 * c['estado']['post_quantum'] / sh:.1f} % "
              f"(base: las {sh} conexiones con ServerHello; sobre todas: "
              f"{100.0 * c['estado']['post_quantum'] / n:.1f} %)")
    print("\nESTADO PQ (% sobre las que tienen ServerHello)")
    for e in ESTADOS:
        print(f"  {e:22}{pct(c['estado'][e], 0 if e == 'unknown' else sh)}")
    print("\nCONEXIONES (% sobre todas)")
    for e in CONEXIONES:
        print(f"  {e:22}{pct(c['conexion'][e], n)}")
    print("\nPOR PROTOCOLO          conexiones  con ServerHello   PQ")
    for p, (a, b, q) in c["proto"].items():
        extra = f"  ({100.0 * q / b:.1f} % de las de ServerHello; {100.0 * q / a:.1f} % de todas)" if b else ""
        print(f"  {p:20}{a:10d}{b:14d}{q:8d}{extra}")
    print("\nVERSION NEGOCIADA (% sobre las que tienen ServerHello)")
    for v, k in c["version"].most_common():
        print(f"  {v:22}{pct(k, sh)}")
    print("\nGRUPOS NEGOCIADOS (% sobre las que tienen ServerHello)")
    for g, k in c["grupo"].most_common():
        print(f"  {g:22}{pct(k, sh)}")
    if c["sin_grupo"]:
        print(f"  {'(ninguno: TLS 1.2 RSA)':22}{pct(c['sin_grupo'], sh)}")
    print(f"\nOFERTAS PQ RECHAZADAS POR EL SERVIDOR ({c['estado']['offered_not_selected']})")
    for (de, a, hrr), k in c["rechazos"].most_common():
        print(f"  {de} -> {a or 'sin grupo (TLS 1.2)'}{'  (con HelloRetryRequest)' if hrr else ''}  x{k}")
    print("\nCLIENTES (por conexion; % sobre todas)")
    for e in ("seguro", "potencialmente_inseguro", "inseguro"):
        print(f"  {e:24}{pct(c['cliente'][e], n)}")
    print(f"\nSERVIDORES ({c['n_servidores']} distintos)")
    for e in ("seguro", "potencialmente_inseguro", "inseguro", "indeterminado"):
        print(f"  {e:24}{pct(c['servidor'][e], c['n_servidores'])}")


if __name__ == "__main__":
    main()
