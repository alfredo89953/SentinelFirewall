"""Punto de entrada de Sentinel L7 Firewall.

Ejecutar con el intérprete firmado (compatible con Smart App Control):
    start pythonw.exe sentinel_fw.pyw
"""
import os
import sys

# pythonw.exe no tiene consola: evitar errores al escribir en stdout/stderr.
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sentinel.app import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
