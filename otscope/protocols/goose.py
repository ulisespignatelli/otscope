"""Dissector de GOOSE (IEC 61850-8-1): mensajes de control entre IED en la subestación.

GOOSE no viaja sobre IP: va directo sobre Ethernet con EtherType 0x88B8, y lo publica
un IED con una dirección MAC de multicast. El dissector recibe el payload que sigue al
EtherType, con esta forma: APPID(2) Length(2) Reserved1(2) Reserved2(2) y después el
PDU ASN.1/BER, cuya etiqueta es 0x61.

Solo lectura: no envía nada a la red.
"""
from ..core import Finding

NAME = "GOOSE"
ETHERTYPE = 0x88B8

# Campos del PDU GOOSE (etiquetas de contexto BER)
TAG_GOCB_REF, TAG_TTL, TAG_DATSET, TAG_GOID = 0x80, 0x81, 0x82, 0x83
TAG_T, TAG_STNUM, TAG_SQNUM, TAG_SIMULATION = 0x84, 0x85, 0x86, 0x87
TAG_CONFREV = 0x88
PDU_TAG = 0x61


def _tlv(buf, pos):
    """Lee una etiqueta BER. Devuelve (etiqueta, valor, posición siguiente) o None."""
    if pos + 2 > len(buf):
        return None
    tag = buf[pos]
    first = buf[pos + 1]
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or n > 4 or pos + 2 + n > len(buf):
            return None
        length = int.from_bytes(buf[pos + 2:pos + 2 + n], "big")
        start = pos + 2 + n
    else:
        length = first
        start = pos + 2
    end = start + length
    if end > len(buf):
        return None
    return tag, buf[start:end], end


def decode(payload):
    """Decodifica un mensaje GOOSE. Devuelve un dict o None si no es GOOSE válido."""
    if len(payload) < 9:
        return None
    appid = int.from_bytes(payload[0:2], "big")
    pdu = _tlv(payload, 8)
    if pdu is None or pdu[0] != PDU_TAG:
        return None
    campos, pos, body = {}, 0, pdu[1]
    while True:
        item = _tlv(body, pos)
        if item is None:
            break
        tag, value, pos = item
        campos[tag] = value
        if pos >= len(body):
            break
    if TAG_GOCB_REF not in campos:
        return None

    def num(tag):
        return int.from_bytes(campos[tag], "big") if tag in campos else None

    return {
        "appid": appid,
        "gocb_ref": campos[TAG_GOCB_REF].decode("latin-1", "replace"),
        "st_num": num(TAG_STNUM),
        "sq_num": num(TAG_SQNUM),
        "simulacion": bool(campos.get(TAG_SIMULATION, b"\x00")[0]) if TAG_SIMULATION in campos else False,
        "conf_rev": num(TAG_CONFREV),
    }


def inspect(ctx, info):
    msg = decode(info["payload"])
    if msg is None:
        return
    src = info["src"]  # dirección MAC del publicador
    ctx.seen_host(src, NAME)
    ctx.scratch.setdefault("goose_pub", set()).add((src, msg["appid"], msg["gocb_ref"]))

    if msg["simulacion"]:
        ctx.add_finding(Finding(
            "alta", NAME, "GOOSE en modo simulación",
            f"{src} publica el GOOSE '{msg['gocb_ref']}' con la bandera de simulación activa. "
            f"Un IED en simulación puede tomar sus mensajes como válidos y afectar protecciones "
            f"o interruptores en la red de operación.",
            src=src))
