"""Dissector de Modbus/TCP (puerto 502) — el protocolo OT más común.

Analiza el header MBAP y el código de función para detectar comandos que
MODIFICAN o CONTROLAN un dispositivo (escrituras, diagnósticos) y patrones de
reconocimiento (enumeración de unit IDs, lectura de identidad del equipo).

Referencia: Modbus Application Protocol Specification v1.1b3.
"""
from collections import deque

from ..core import Finding

NAME = "Modbus"
PORTS = [502]

# Códigos de función de escritura: cambian el estado del dispositivo.
WRITE_FC = {5: "Write Single Coil", 6: "Write Single Register",
            15: "Write Multiple Coils", 16: "Write Multiple Registers",
            22: "Mask Write Register", 23: "Read/Write Multiple Registers"}
READ_FC = {1: "Read Coils", 2: "Read Discrete Inputs",
           3: "Read Holding Registers", 4: "Read Input Registers"}
# Diagnóstico / control: pueden reiniciar comunicaciones o forzar modo escucha.
DIAG_FC = {8: "Diagnostics", 17: "Report Server ID"}
RECON_FC = {43: "Read Device Identification (MEI)", 7: "Read Exception Status",
            11: "Get Comm Event Counter", 12: "Get Comm Event Log"}

ENUM_THRESHOLD = 6  # unit IDs distintos desde un mismo origen => posible barrido
RATE_LIMIT = 50     # solicitudes por segundo desde un mismo origen (referencia, como en der-ot-security)
ILLEGAL_LIMIT = 3   # respuestas "dirección ilegal" (excepción 2) hacia un mismo maestro
MAX_REGS = 10000    # tope de registros distintos guardados para el baseline


def _written_regs(fc, data):
    """Registros alcanzados por una escritura (FC 6 y 16). Lista vacía si no se puede leer."""
    if fc == 6 and len(data) >= 4:
        return [int.from_bytes(data[0:2], "big")]
    if fc == 16 and len(data) >= 5:
        addr = int.from_bytes(data[0:2], "big")
        qty = int.from_bytes(data[2:4], "big")
        if 1 <= qty <= 123 and data[4] == 2 * qty:
            return list(range(addr, addr + qty))
    return []


def _state(ctx):
    return ctx.scratch.setdefault("modbus", {})  # src -> {"units": set, "fcs": set}


def split_adus(payload):
    """Separa los ADU de un segmento TCP, que pueden venir varios seguidos.

    Un segmento con una lectura seguida de una escritura tiene dos ADU, y si solo
    se mira el primero la escritura queda sin analizar. Con una cabecera inválida
    no se intenta separar: se devuelve el resto como un único ADU, igual que antes,
    para que una trama dañada no oculte un comando. Un ADU final incompleto también
    se conserva, porque el código de función ya viene en la cabecera.
    """
    adus, buf = [], payload
    while len(buf) >= 8:
        protocol_id = (buf[2] << 8) | buf[3]
        if protocol_id != 0:
            break  # no es Modbus/TCP
        length = (buf[4] << 8) | buf[5]
        if not 2 <= length <= 254:
            adus.append(buf)  # no se puede separar: se analiza tal cual
            break
        total = 6 + length
        adus.append(buf[:total])
        buf = buf[total:]
    return adus


def inspect(ctx, info):
    if not info["to_service"]:
        _response(ctx, info)  # respuestas del dispositivo: excepciones de dirección ilegal
        return
    # Solo nos interesan los COMANDOS hacia el dispositivo (cliente -> PLC).
    for adu in split_adus(info["payload"]):
        if info.get("ts") is not None:
            _rate(ctx, info["src"], info["ts"])
        _inspect_adu(ctx, info, adu)


def _rate(ctx, src, ts):
    """Cuenta las solicitudes de un origen en la última ventana de 1 segundo."""
    windows = ctx.scratch.setdefault("modbus_rate", {})
    window = windows.setdefault(src, deque())
    window.append(ts)
    while window and ts - window[0] > 1.0:
        window.popleft()
    peak = ctx.scratch.setdefault("modbus_peak", {})
    peak[src] = max(peak.get(src, 0), len(window))


def _response(ctx, info):
    # Para la respuesta, src es el maestro (igual que en la solicitud).
    for adu in split_adus(info["payload"]):
        if len(adu) < 9:
            continue
        if adu[7] & 0x80 and adu[8] == 2:
            illegal = ctx.scratch.setdefault("modbus_illegal", {})
            illegal[info["src"]] = illegal.get(info["src"], 0) + 1


def _inspect_adu(ctx, info, adu):
    # MBAP: transaction(2) protocol(2) length(2) unit(1) | PDU: function(1) ...
    unit_id = adu[6]
    fc = adu[7]
    is_exception = bool(fc & 0x80)
    base_fc = fc & 0x7F

    if is_exception:
        return

    src, dst = info["src"], info["dst"]
    ctx.scratch.setdefault("modbus_pares", set()).add((src, dst, base_fc))
    if base_fc in (6, 16):
        regs = ctx.scratch.setdefault("modbus_regs", set())
        for reg in _written_regs(base_fc, adu[8:]):
            if len(regs) < MAX_REGS:
                regs.add((src, dst, reg))
    st = _state(ctx)
    entry = st.setdefault(src, {"units": set(), "fcs": set()})
    entry["units"].add(unit_id)
    entry["fcs"].add(base_fc)

    if base_fc in WRITE_FC:
        ctx.add_finding(Finding(
            "alta", NAME, "Comando de escritura a un dispositivo",
            f"{src} envió '{WRITE_FC[base_fc]}' (FC {base_fc}) al dispositivo {dst} "
            f"(unit {unit_id}). Alguien está modificando el estado de un PLC/equipo.",
            src=src, dst=dst))
    elif base_fc == 8:
        ctx.add_finding(Finding(
            "critica", NAME, "Comando de diagnóstico/control",
            f"{src} envió 'Diagnostics' (FC 8) a {dst} (unit {unit_id}). "
            f"Puede reiniciar comunicaciones o forzar modo escucha: alto impacto operativo.",
            src=src, dst=dst))
    elif base_fc in RECON_FC:
        ctx.add_finding(Finding(
            "media", NAME, "Reconocimiento del dispositivo",
            f"{src} consultó '{RECON_FC[base_fc]}' (FC {base_fc}) a {dst}. "
            f"Típico de una fase de reconocimiento/enumeración.",
            src=src, dst=dst))
    elif base_fc == 17:
        ctx.add_finding(Finding(
            "media", NAME, "Reconocimiento del dispositivo",
            f"{src} pidió 'Report Server ID' (FC 17) a {dst}.", src=src, dst=dst))


def finalize(ctx):
    st = ctx.scratch.get("modbus", {})
    for src, entry in st.items():
        if len(entry["units"]) >= ENUM_THRESHOLD:
            ctx.add_finding(Finding(
                "media", NAME, "Barrido de unit IDs (reconocimiento)",
                f"{src} se dirigió a {len(entry['units'])} unit IDs distintos. "
                f"Patrón típico de un escaneo/enumeración de dispositivos Modbus.",
                src=src))
    for src, n in ctx.scratch.get("modbus_peak", {}).items():
        if n > RATE_LIMIT:
            ctx.add_finding(Finding(
                "alta", NAME, "Tasa de solicitudes anómala",
                f"{src} envió {n} solicitudes Modbus en un segundo (referencia: {RATE_LIMIT}). "
                f"Puede ser una inundación que degrada al PLC o un polling mal configurado.",
                src=src))
    for src, n in ctx.scratch.get("modbus_illegal", {}).items():
        if n >= ILLEGAL_LIMIT:
            ctx.add_finding(Finding(
                "media", NAME, "Barrido de registros (reconocimiento)",
                f"{src} recibió {n} respuestas 'dirección ilegal': recorre el mapa de registros "
                f"del dispositivo buscando direcciones que existen.",
                src=src))