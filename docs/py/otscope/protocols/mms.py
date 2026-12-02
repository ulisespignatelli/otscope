"""Dissector profundo de MMS (ISO 9506) sobre TCP 102 — IEC 61850-8-1 en subestaciones.

En IEC 61850 el cliente (SCADA / HMI / gateway) habla MMS con los IED. Por MMS pasan
las escrituras (incluidos los comandos Operate sobre los atributos de control),
la toma de control, el arranque/parada de programas y las descargas de configuración.

Pila: TPKT (RFC 1006) -> COTP DT -> sesión (SPDU 01 00) -> presentación (0x61)
-> PDU MMS en BER. Solo miramos el PDU confirmed-Request (0xA0) y su número de
servicio (choice de ConfirmedServiceRequest), sin decodificar los datos.

Alcance:
  alta  -> Write, takeControl, start/resume, stop/reset/kill, descarga y borrado de programas.
  media -> lecturas masivas (muchas variables en un Read), Identify y enumeración.

Referencia: ISO 9506-2 (ConfirmedServiceRequest), IEC 61850-8-1.
"""
from ..core import Finding

NAME = "MMS (IEC 61850)"
PORTS = [102]

# Números de servicio (choice de ConfirmedServiceRequest, ISO 9506-2).
SVC_GET_NAME_LIST = 1
SVC_IDENTIFY = 2
SVC_READ = 4
SVC_WRITE = 5
SVC_GET_VAR_ATTR = 6
SVC_INIT_DOWNLOAD = 26
SVC_INIT_UPLOAD = 29
SVC_TAKE_CONTROL = 19
SVC_START, SVC_STOP, SVC_RESUME, SVC_RESET, SVC_KILL = 40, 41, 42, 43, 44
SVC_DELETE_PROGRAM = 39
PROGRAM_CONTROL = {SVC_START: "start", SVC_STOP: "stop", SVC_RESUME: "resume",
                   SVC_RESET: "reset", SVC_KILL: "kill"}
ENUM_SVCS = {SVC_GET_NAME_LIST, SVC_IDENTIFY, SVC_GET_VAR_ATTR}

READ_BULK = 20        # variables en un solo Read a partir de las que se considera masivo
ENUM_THRESHOLD = 6    # solicitudes de enumeración distintas => barrido


def _tlv(b, i):
    """Lee el TLV en b[i]. Devuelve (tag, número_de_tag, inicio_contenido, fin)."""
    t = b[i]
    i += 1
    num = t & 0x1F
    if num == 0x1F:  # número de tag en forma larga (base 128)
        num = 0
        while True:
            x = b[i]
            i += 1
            num = (num << 7) | (x & 0x7F)
            if not x & 0x80:
                break
    ln = b[i]
    i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    return t, num, i, i + ln


def _children(data):
    """TLVs de primer nivel de data; se detiene ante datos mal formados."""
    i = 0
    while i < len(data):
        try:
            t, num, c0, end = _tlv(data, i)
        except IndexError:
            return
        if end > len(data):
            return
        yield t, num, c0, end
        i = end


def _body(p):
    """Devuelve el contenido BER con el PDU MMS, o None si el payload no es MMS.

    Hay dos formas: con la pila completa (sesión 01 00 y presentación 0x61) o con el
    PDU MMS directo después de COTP (capturas de referencia sin presentación).
    S7comm lleva 0x32 después de COTP, así que no se confunde con MMS (0xA0-0xAD).
    """
    if len(p) < 8 or p[0] != 3 or p[4] != 0x02 or p[5] != 0xF0:
        return None  # TPKT + COTP DT
    b = p[7:]
    while b[:2] == b"\x01\x00":  # cabeceras de sesión (SPDU)
        b = b[2:]
    if b[:1] == b"\x61" or (b[:1] and 0xA0 <= b[0] <= 0xAD):
        return b
    return None


def is_mms(payload):
    return _body(payload) is not None


def _requests(data, out):
    """Junta (número_de_servicio, contenido) de cada confirmed-Request encontrado."""
    for t, _num, c0, end in _children(data):
        if t == 0xA0 and c0 < end and data[c0] == 0x02:  # confirmed-RequestPDU: invokeID primero
            _, _, _, k = _tlv(data, c0)
            if k < end:
                _, sn, sc0, sk = _tlv(data, k)
                out.append((sn, data[sc0:sk]))
        elif t & 0x20:
            _requests(data[c0:end], out)


def _read_items(content):
    """Cuenta las variables de un Read: los SEQUENCE del listOfVariable."""
    for t, _num, c0, end in _children(content):
        if t == 0xA0:  # listOfVariable
            return sum(1 for tt, _n, _c, _e in _children(content[c0:end]) if tt == 0x30)
        if t & 0x20:
            n = _read_items(content[c0:end])
            if n:
                return n
    return 0


def inspect(ctx, info):
    p = info["payload"]
    if not info["to_service"]:
        return
    body = _body(p)
    if body is None:
        return
    src, dst = info["src"], info["dst"]
    reqs = []
    try:
        _requests(body, reqs)
    except IndexError:
        pass  # PDU incompleto o truncado: no es fatal
    for sn, content in reqs:
        _apply(ctx, src, dst, sn, content)


def _apply(ctx, src, dst, sn, content):
    if sn == SVC_TAKE_CONTROL:
        ctx.add_finding(Finding(
            "alta", NAME, "Toma de control (takeControl)",
            f"{src} tomó el control de {dst}. Mientras dura, otros clientes no pueden "
            f"operar el equipo.", src=src, dst=dst))
    elif sn == SVC_WRITE:
        ctx.add_finding(Finding(
            "alta", NAME, "Escritura de variables por MMS (Write)",
            f"{src} escribió variables en {dst}. En IEC 61850 los comandos Operate "
            f"viajan como escrituras sobre los atributos de control.", src=src, dst=dst))
    elif sn in PROGRAM_CONTROL:
        ctx.add_finding(Finding(
            "alta", NAME, "Control de programa MMS (start/stop/resume/reset/kill)",
            f"{src} envió '{PROGRAM_CONTROL[sn]}' a {dst}. Cambia el estado de ejecución "
            f"del dispositivo.", src=src, dst=dst))
    elif sn in (SVC_INIT_DOWNLOAD, SVC_INIT_UPLOAD, SVC_DELETE_PROGRAM):
        accion = {SVC_INIT_DOWNLOAD: "descarga", SVC_INIT_UPLOAD: "subida",
                  SVC_DELETE_PROGRAM: "borrado"}[sn]
        ctx.add_finding(Finding(
            "alta", NAME, f"Transferencia de programa MMS ({accion})",
            f"{src} inició una {accion} de programa/configuración con {dst}. Puede "
            f"reemplazar o extraer la lógica del IED.", src=src, dst=dst))
    elif sn == SVC_READ:
        n = _read_items(content)
        if n >= READ_BULK:
            ctx.add_finding(Finding(
                "media", NAME, "Lectura masiva de variables (MMS)",
                f"{src} leyó {n} variables de {dst} en una sola solicitud. Puede ser "
                f"recolección de datos o reconocimiento del modelo del IED.",
                src=src, dst=dst))
    elif sn == SVC_IDENTIFY:
        ctx.add_finding(Finding(
            "media", NAME, "Identificación del dispositivo (Identify)",
            f"{src} pidió la identidad de {dst} (fabricante, modelo, versión). "
            f"Típico del reconocimiento previo a un ataque.", src=src, dst=dst))
    if sn in ENUM_SVCS:
        enum = ctx.scratch.setdefault("mms_enum", {})
        enum[src] = enum.get(src, 0) + 1


def finalize(ctx):
    for src, n in ctx.scratch.get("mms_enum", {}).items():
        if n >= ENUM_THRESHOLD:
            ctx.add_finding(Finding(
                "media", NAME, "Enumeración de objetos MMS (reconocimiento)",
                f"{src} pidió la lista de objetos o atributos del IED {n} veces. "
                f"Recorre el modelo de datos del dispositivo buscando puntos útiles.",
                src=src))
