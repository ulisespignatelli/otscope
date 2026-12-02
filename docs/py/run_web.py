"""Puente entre la página web y el motor de OTScope (corre dentro de Pyodide).

analyze() recibe la ruta de un pcap ya escrito en el sistema virtual y devuelve
el informe como JSON (el mismo payload que usa el CLI con --json).
"""
import json

from otscope import analyze, build_registry, report


def analyze_pcap(path, name):
    ctx = analyze(path, build_registry())
    return json.dumps(report.to_payload(ctx, name), ensure_ascii=False)