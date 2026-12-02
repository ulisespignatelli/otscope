"""Prepara la página web de OTScope (docs/) para GitHub Pages.

Copia el motor (otscope/) a docs/py/ y genera docs/py/files.json con la lista
de archivos que la página descarga a Pyodide. Ejecutar desde la raíz del repo:

    python scripts/build_web.py
"""
import json
import os
import shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "otscope")
DST = os.path.join(ROOT, "docs", "py", "otscope")
SAMPLE_SRC = os.path.join(ROOT, "samples", "sample.pcap")
SAMPLE_DST = os.path.join(ROOT, "docs", "samples", "sample.pcap")


def main():
    if os.path.isdir(DST):
        shutil.rmtree(DST)
    shutil.copytree(SRC, DST, ignore=shutil.ignore_patterns("__pycache__"))
    os.makedirs(os.path.dirname(SAMPLE_DST), exist_ok=True)
    shutil.copy(SAMPLE_SRC, SAMPLE_DST)
    files = []
    for dirpath, _, names in os.walk(DST):
        for n in names:
            if n.endswith(".py"):
                files.append(os.path.relpath(os.path.join(dirpath, n), os.path.join(ROOT, "docs", "py")).replace(os.sep, "/"))
    files.append("run_web.py")
    with open(os.path.join(ROOT, "docs", "py", "files.json"), "w", encoding="utf-8") as f:
        json.dump(sorted(files), f, indent=1)
    print(f"[+] {len(files)} archivos del motor listos en docs/py/")


if __name__ == "__main__":
    main()