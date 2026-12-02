"""Puerto 102 compartido por S7comm (Siemens) y MMS (IEC 61850-8-1).

core pregunta a pick(payload) qué dissector corresponde a cada paquete: MMS si el
payload trae la presentación 0x61 tras TPKT/COTP, y S7comm en cualquier otro caso.
"""
from . import mms, s7comm

NAME = "S7comm / MMS"
PORTS = [102]


def pick(payload):
    return mms if mms.is_mms(payload) else s7comm


def inspect(ctx, info):
    pick(info["payload"]).inspect(ctx, info)


def finalize(ctx):
    for mod in (mms, s7comm):
        if hasattr(mod, "finalize"):
            mod.finalize(ctx)
