from __future__ import annotations

import struct
from typing import Any, Dict, Optional

from .parsers_hex import identify_by_name
from .protocol_kb import BACNET_SERVICES, CIP_SERVICES, DNP3_FC, IEC104_TYPEIDS, MODBUS_FC, S7_FUNCTIONS

# ═══════════════════════════════════════════════════════════════
# PACKET DECODERS (offline hex → structured fields)
# ═══════════════════════════════════════════════════════════════


def _u8(b: bytes, i: int) -> int:
    return b[i] if 0 <= i < len(b) else 0

def _u16be(b: bytes, i: int) -> int:
    if i + 1 >= len(b):
        return 0
    return (b[i] << 8) | b[i + 1]

def _u16le(b: bytes, i: int) -> int:
    if i + 1 >= len(b):
        return 0
    return b[i] | (b[i + 1] << 8)

def _u32be(b: bytes, i: int) -> int:
    if i + 3 >= len(b):
        return 0
    return struct.unpack_from(">I", b, i)[0]

def _u32le(b: bytes, i: int) -> int:
    if i + 3 >= len(b):
        return 0
    return struct.unpack_from("<I", b, i)[0]

def decode_modbus(data: bytes) -> Dict[str, Any]:
    """Decode Modbus/TCP MBAP + PDU. Tolerant of short buffers."""
    out: Dict[str, Any] = {"protocol": "modbus-tcp", "ok": False, "fields": {}, "risks": []}
    if len(data) < 8:
        out["error"] = "Need ≥8 bytes for MBAP+FC"
        return out
    tid = _u16be(data, 0)
    pid = _u16be(data, 2)
    length = _u16be(data, 4)
    uid = _u8(data, 6)
    fc = _u8(data, 7)
    out["fields"] = {
        "transaction_id": tid, "protocol_id": pid, "length": length,
        "unit_id": uid, "function_code": fc,
    }
    if pid != 0:
        out["risks"].append("Non-zero Protocol ID (expected 0 for Modbus/TCP)")
    meta = MODBUS_FC.get(fc & 0x7F)
    if meta:
        out["fields"]["function_name"] = meta["name"]
        out["fields"]["access"] = meta["access"]
        out["fields"]["fc_risk"] = meta["risk"]
        if meta["risk"] in ("high", "critical"):
            out["risks"].append(f"Write/admin FC {fc}: {meta['name']} ({meta['risk']})")
    else:
        out["fields"]["function_name"] = f"Unknown FC {fc}"
    if fc & 0x80:
        out["fields"]["exception"] = True
        if len(data) > 8:
            out["fields"]["exception_code"] = _u8(data, 8)
    # Lightweight data parse for common FCs
    if fc in (1, 2, 3, 4) and len(data) >= 12:
        out["fields"]["start_address"] = _u16be(data, 8)
        out["fields"]["quantity"] = _u16be(data, 10)
    elif fc in (5, 6) and len(data) >= 12:
        out["fields"]["address"] = _u16be(data, 8)
        out["fields"]["value"] = _u16be(data, 10)
    elif fc in (15, 16) and len(data) >= 13:
        out["fields"]["start_address"] = _u16be(data, 8)
        out["fields"]["quantity"] = _u16be(data, 10)
        out["fields"]["byte_count"] = _u8(data, 12)
    out["ok"] = True
    out["summary"] = (f"Modbus/TCP Unit={uid} FC={fc}"
                      f"({out['fields'].get('function_name','?')})")
    return out

def decode_dnp3(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"protocol": "dnp3", "ok": False, "fields": {}, "risks": []}
    if len(data) < 10:
        out["error"] = "Need ≥10 bytes for DNP3 data-link header"
        return out
    # Sync 0x0564
    if not (data[0] == 0x05 and data[1] == 0x64):
        # try to find sync
        idx = data.find(b"\x05\x64")
        if idx < 0:
            out["error"] = "DNP3 sync (0x0564) not found"
            return out
        data = data[idx:]
    length = _u8(data, 2)
    ctrl = _u8(data, 3)
    dest = _u16le(data, 4)
    src = _u16le(data, 6)
    out["fields"] = {
        "length": length, "control": ctrl,
        "dir": bool(ctrl & 0x80), "prm": bool(ctrl & 0x40),
        "fcb": bool(ctrl & 0x20), "fcv": bool(ctrl & 0x10),
        "link_fc": ctrl & 0x0F,
        "destination": dest, "source": src,
    }
    # Transport + Application if present (after 2-byte CRC)
    if len(data) >= 13:
        th = _u8(data, 10)
        out["fields"]["transport_seq"] = th & 0x3F
        out["fields"]["transport_fir"] = bool(th & 0x40)
        out["fields"]["transport_fin"] = bool(th & 0x80)
    if len(data) >= 14:
        app = _u8(data, 12) if False else _u8(data, 11)  # noqa — keep tolerant
        # Application header typically after transport
        ah_off = 11
        if len(data) > ah_off + 1:
            app_ctrl = _u8(data, ah_off)
            app_fc = _u8(data, ah_off + 1)
            out["fields"]["app_control"] = app_ctrl
            out["fields"]["app_fc"] = app_fc
            meta = DNP3_FC.get(app_fc)
            if meta:
                out["fields"]["app_fc_name"] = meta["name"]
                out["fields"]["app_risk"] = meta["risk"]
                if meta["risk"] in ("high", "critical"):
                    out["risks"].append(f"DNP3 {meta['name']} (FC={app_fc}) — {meta['risk']}")
    out["ok"] = True
    out["summary"] = (f"DNP3 src={src} dst={dest} "
                      f"app_fc={out['fields'].get('app_fc','?')}"
                      f"({out['fields'].get('app_fc_name','')})")
    return out

def decode_s7(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"protocol": "s7comm", "ok": False, "fields": {}, "risks": []}
    if len(data) < 7:
        out["error"] = "Need ≥7 bytes for TPKT+COTP"
        return out
    # TPKT
    ver = _u8(data, 0)
    reserved = _u8(data, 1)
    tpkt_len = _u16be(data, 2)
    out["fields"]["tpkt_version"] = ver
    out["fields"]["tpkt_length"] = tpkt_len
    if ver != 3:
        out["risks"].append(f"Unexpected TPKT version {ver}")
    # COTP
    cotp_len = _u8(data, 4)
    pdu_type = _u8(data, 5)
    out["fields"]["cotp_len"] = cotp_len
    out["fields"]["cotp_pdu_type"] = pdu_type
    cotp_names = {0xE0: "CR", 0xD0: "CC", 0xF0: "DT", 0x80: "DR", 0xC0: "AK"}
    out["fields"]["cotp_pdu_name"] = cotp_names.get(pdu_type & 0xF0, f"0x{pdu_type:02X}")
    # S7 header follows COTP header (cotp_len + 1 bytes starting at offset 4)
    s7_off = 4 + cotp_len + 1
    if len(data) < s7_off + 10:
        out["ok"] = True
        out["summary"] = f"TPKT/COTP {out['fields']['cotp_pdu_name']} (no S7 body)"
        return out
    protocol_id = _u8(data, s7_off)
    rosctr = _u8(data, s7_off + 1)
    out["fields"]["s7_protocol_id"] = protocol_id
    out["fields"]["rosctr"] = rosctr
    rosctr_names = {0x01: "JOB", 0x02: "ACK", 0x03: "ACK_DATA", 0x07: "USERDATA"}
    out["fields"]["rosctr_name"] = rosctr_names.get(rosctr, f"0x{rosctr:02X}")
    param_len = _u16be(data, s7_off + 6)
    data_len = _u16be(data, s7_off + 8)
    out["fields"]["param_len"] = param_len
    out["fields"]["data_len"] = data_len
    # Function
    param_off = s7_off + 10
    if rosctr in (0x01, 0x02, 0x03) and len(data) > param_off:
        func = _u8(data, param_off)
        out["fields"]["function"] = func
        # Match against known
        for (fg, fn), meta in S7_FUNCTIONS.items():
            if func == fg or func == fn or (fg, fn) == (func, 0):
                out["fields"]["function_name"] = meta["name"]
                out["fields"]["function_risk"] = meta["risk"]
                if meta["risk"] in ("high", "critical"):
                    out["risks"].append(f"S7 {meta['name']} — {meta['risk']}")
                break
        else:
            # Direct map of common function bytes
            fname = {0x04: "Read Var", 0x05: "Write Var", 0x1A: "Request Download",
                     0x1B: "Download Block", 0x1C: "Download Ended",
                     0x1D: "Start Upload", 0x1E: "Upload", 0x1F: "End Upload",
                     0x28: "PI-Service", 0x29: "PLC Stop"}.get(func)
            if fname:
                out["fields"]["function_name"] = fname
                risk = "critical" if func in (0x1A, 0x1B, 0x1C, 0x28, 0x29) else (
                    "high" if func in (0x05, 0x1D, 0x1E, 0x1F) else "low")
                out["fields"]["function_risk"] = risk
                if risk in ("high", "critical"):
                    out["risks"].append(f"S7 {fname} — {risk}")
    # S7commPlus magic
    if protocol_id == 0x72:
        out["protocol"] = "s7comm-plus"
        out["fields"]["s7plus"] = True
    out["ok"] = True
    out["summary"] = (f"{out['protocol']} COTP={out['fields']['cotp_pdu_name']} "
                      f"ROSCTR={out['fields'].get('rosctr_name','?')} "
                      f"FN={out['fields'].get('function_name','?')}")
    return out

def decode_enip(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"protocol": "enip-cip", "ok": False, "fields": {}, "risks": []}
    if len(data) < 24:
        out["error"] = "Need ≥24 bytes for EtherNet/IP encapsulation header"
        return out
    cmd = _u16le(data, 0)
    length = _u16le(data, 2)
    session = _u32le(data, 4)
    status = _u32le(data, 8)
    options = _u32le(data, 20)
    cmd_names = {
        0x0001: "NOP", 0x0004: "ListServices", 0x0063: "ListIdentity",
        0x0064: "ListInterfaces", 0x0065: "RegisterSession",
        0x0066: "UnRegisterSession", 0x006F: "SendRRData",
        0x0070: "SendUnitData", 0x0072: "IndicateStatus", 0x0073: "Cancel",
    }
    out["fields"] = {
        "command": cmd, "command_name": cmd_names.get(cmd, f"0x{cmd:04X}"),
        "length": length, "session_handle": session, "status": status,
        "options": options,
    }
    if cmd == 0x0063:
        out["risks"].append("ListIdentity — common reconnaissance command (T0846)")
    # CIP inside SendRRData
    if cmd in (0x006F, 0x0070) and len(data) >= 36:
        # Interface handle (4) + timeout (2) + item count (2) ...
        item_count = _u16le(data, 30)
        out["fields"]["cpf_item_count"] = item_count
        # Try to find CIP service byte in remaining
        rest = data[24:]
        for i in range(min(len(rest) - 1, 64)):
            svc = rest[i]
            svc_id = svc & 0x7F
            if svc_id in CIP_SERVICES:
                meta = CIP_SERVICES[svc_id]
                out["fields"]["cip_service"] = svc_id
                out["fields"]["cip_service_name"] = meta["name"]
                out["fields"]["cip_response"] = bool(svc & 0x80)
                out["fields"]["cip_risk"] = meta["risk"]
                if meta["risk"] in ("high", "critical"):
                    out["risks"].append(f"CIP {meta['name']} — {meta['risk']}")
                break
    out["ok"] = True
    out["summary"] = (f"ENIP {out['fields']['command_name']} "
                      f"session=0x{session:08X} "
                      f"CIP={out['fields'].get('cip_service_name','')}")
    return out

def decode_bacnet(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"protocol": "bacnet", "ok": False, "fields": {}, "risks": []}
    if len(data) < 4:
        out["error"] = "Need ≥4 bytes for BVLC"
        return out
    bvlc_type = _u8(data, 0)
    bvlc_func = _u8(data, 1)
    bvlc_len = _u16be(data, 2)
    out["fields"]["bvlc_type"] = bvlc_type
    out["fields"]["bvlc_function"] = bvlc_func
    out["fields"]["bvlc_length"] = bvlc_len
    bvlc_names = {
        0x00: "BVLC-Result", 0x01: "Write-Broadcast-Distribution-Table",
        0x02: "Read-Broadcast-Distribution-Table", 0x04: "Forwarded-NPDU",
        0x05: "Register-Foreign-Device", 0x0A: "Original-Unicast-NPDU",
        0x0B: "Original-Broadcast-NPDU", 0x0C: "Secure-BVLL",
    }
    out["fields"]["bvlc_name"] = bvlc_names.get(bvlc_func, f"0x{bvlc_func:02X}")
    if bvlc_type != 0x81:
        out["risks"].append(f"Unexpected BVLC type 0x{bvlc_type:02X} (expect 0x81)")
    # NPDU
    if len(data) < 6:
        out["ok"] = True
        out["summary"] = f"BACnet BVLC {out['fields']['bvlc_name']}"
        return out
    npci = _u8(data, 4)
    out["fields"]["npdu_version"] = npci  # actually version is byte 4, control is 5
    # Correct: byte4 = version (1), byte5 = control
    version = _u8(data, 4)
    control = _u8(data, 5) if len(data) > 5 else 0
    out["fields"]["npdu_version"] = version
    out["fields"]["npdu_control"] = control
    out["fields"]["npdu_expecting_reply"] = bool(control & 0x04)
    out["fields"]["npdu_network_msg"] = bool(control & 0x80)
    # APDU — skip optional DNET/SNET addressing (simplified)
    apdu_off = 6
    if control & 0x20:  # DNET present
        apdu_off += 3
        if len(data) > apdu_off:
            dlen = _u8(data, apdu_off - 1) if False else 0
        # tolerant: try common offset
        apdu_off = 6 + 2 + 1  # DNET(2)+DLEN(1) then DADR...
        # Fall back: scan for APDU PDU type nibble
    # Simplified: look at byte 6 as APDU if no addressing
    if not (control & 0x20) and not (control & 0x08):
        apdu_off = 6
    else:
        apdu_off = min(len(data) - 1, 10)
    if len(data) > apdu_off:
        pdu_type = (_u8(data, apdu_off) >> 4) & 0x0F
        svc = _u8(data, apdu_off + 1) if len(data) > apdu_off + 1 else 0
        out["fields"]["apdu_pdu_type"] = pdu_type
        out["fields"]["apdu_service"] = svc
        pdu_names = {0: "Confirmed-Request", 1: "Unconfirmed-Request",
                     2: "SimpleACK", 3: "ComplexACK", 4: "SegmentACK",
                     5: "Error", 6: "Reject", 7: "Abort"}
        out["fields"]["apdu_pdu_name"] = pdu_names.get(pdu_type, str(pdu_type))
        key = svc if pdu_type == 0 else (0x80 | svc if pdu_type == 1 else -1)
        meta = BACNET_SERVICES.get(key) or BACNET_SERVICES.get(svc)
        if meta:
            out["fields"]["service_name"] = meta["name"]
            out["fields"]["service_risk"] = meta["risk"]
            if meta["risk"] in ("high", "critical"):
                out["risks"].append(f"BACnet {meta['name']} — {meta['risk']}")
    out["ok"] = True
    out["summary"] = (f"BACnet {out['fields']['bvlc_name']} "
                      f"{out['fields'].get('apdu_pdu_name','')} "
                      f"{out['fields'].get('service_name','')}")
    return out

def decode_opcua(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"protocol": "opcua", "ok": False, "fields": {}, "risks": []}
    if len(data) < 8:
        out["error"] = "Need ≥8 bytes for OPC UA Message Header"
        return out
    msg_type = data[0:3].decode("ascii", errors="replace")
    chunk = chr(data[3]) if data[3] < 128 else "?"
    size = _u32le(data, 4)
    out["fields"] = {"message_type": msg_type, "chunk": chunk, "message_size": size}
    type_names = {
        "HEL": "Hello", "ACK": "Acknowledge", "ERR": "Error",
        "RHE": "ReverseHello", "MSG": "Message", "OPN": "OpenSecureChannel",
        "CLO": "CloseSecureChannel",
    }
    out["fields"]["message_name"] = type_names.get(msg_type, msg_type)
    if msg_type == "HEL" and len(data) >= 28:
        out["fields"]["protocol_version"] = _u32le(data, 8)
        out["fields"]["receive_buffer"] = _u32le(data, 12)
        out["fields"]["send_buffer"] = _u32le(data, 16)
        out["fields"]["max_message"] = _u32le(data, 20)
        out["fields"]["max_chunk"] = _u32le(data, 24)
        # Endpoint URL follows
        if len(data) >= 32:
            url_len = _u32le(data, 28)
            url = data[32:32 + max(0, min(url_len, len(data) - 32))]
            out["fields"]["endpoint_url"] = url.decode("utf-8", errors="replace")
            if "opc.tcp://" in out["fields"]["endpoint_url"]:
                out["risks"].append("Endpoint advertises opc.tcp (check SecurityPolicy)")
    if msg_type == "OPN":
        out["risks"].append("OpenSecureChannel — verify SecurityMode != None")
    # Scan for SecurityPolicy#None ascii
    if b"SecurityPolicy#None" in data or b"/None" in data:
        out["risks"].append("SecurityPolicy#None detected — no crypto (CRITICAL)")
        out["fields"]["security_policy"] = "None"
    out["ok"] = True
    out["summary"] = f"OPC UA {out['fields']['message_name']} size={size}"
    return out

def decode_iec104(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"protocol": "iec104", "ok": False, "fields": {}, "risks": []}
    if len(data) < 6:
        out["error"] = "Need ≥6 bytes for IEC-104 APCI"
        return out
    start = _u8(data, 0)
    apdu_len = _u8(data, 1)
    out["fields"]["start"] = start
    out["fields"]["apdu_length"] = apdu_len
    if start != 0x68:
        out["error"] = f"Bad start byte 0x{start:02X} (expect 0x68)"
        return out
    b1 = _u8(data, 2)
    if (b1 & 0x01) == 0:
        frame = "I"
        send_seq = ((b1 >> 1) | (_u8(data, 3) << 7)) & 0x7FFF
        recv_seq = ((_u8(data, 4) >> 1) | (_u8(data, 5) << 7)) & 0x7FFF
        out["fields"]["send_seq"] = send_seq
        out["fields"]["recv_seq"] = recv_seq
    elif (b1 & 0x03) == 0x01:
        frame = "S"
    else:
        frame = "U"
        out["fields"]["u_function"] = {
            0x07: "STARTDT act", 0x0B: "STARTDT con",
            0x13: "STOPDT act", 0x23: "STOPDT con",
            0x43: "TESTFR act", 0x83: "TESTFR con",
        }.get(b1, f"0x{b1:02X}")
    out["fields"]["frame_type"] = frame
    if frame == "I" and len(data) >= 9:
        typeid = _u8(data, 6)
        vsq = _u8(data, 7)
        cot = _u8(data, 8)
        out["fields"]["type_id"] = typeid
        out["fields"]["vsq"] = vsq
        out["fields"]["cot"] = cot & 0x3F
        out["fields"]["cot_test"] = bool(cot & 0x80)
        out["fields"]["cot_negative"] = bool(cot & 0x40)
        meta = IEC104_TYPEIDS.get(typeid)
        if meta:
            out["fields"]["type_name"] = meta["name"]
            out["fields"]["type_dir"] = meta["dir"]
            out["fields"]["type_risk"] = meta["risk"]
            if meta["risk"] in ("high", "critical"):
                out["risks"].append(f"IEC-104 {meta['name']} command — {meta['risk']}")
    out["ok"] = True
    out["summary"] = (f"IEC-104 {frame}-frame "
                      f"{out['fields'].get('type_name', out['fields'].get('u_function',''))}")
    return out

def decode_profinet_dcp(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"protocol": "profinet", "ok": False, "fields": {}, "risks": []}
    # PN-DCP over Ethernet: EtherType 0x8892, frame_id 0xFEFF / 0xFEFE ...
    if len(data) < 12:
        out["error"] = "Need ≥12 bytes"
        return out
    # Try to find FrameID
    frame_id = None
    offset = 0
    for i in range(min(len(data) - 2, 32)):
        fid = _u16be(data, i)
        if fid in (0xFEFE, 0xFEFF, 0xFF00, 0xFF01):
            frame_id = fid
            offset = i
            break
    if frame_id is None:
        # Maybe raw DCP starting at 0
        service_id = _u8(data, 0)
        service_type = _u8(data, 1)
        if service_id in (0x01, 0x02, 0x03, 0x04, 0x05):
            frame_id = 0
            offset = 0
        else:
            out["error"] = "PN-DCP FrameID not found"
            return out
    out["fields"]["frame_id"] = frame_id
    sid = _u8(data, offset + (2 if frame_id else 0))
    stype = _u8(data, offset + (3 if frame_id else 1))
    xid = _u32be(data, offset + (4 if frame_id else 2)) if len(data) > offset + 6 else 0
    out["fields"]["service_id"] = sid
    out["fields"]["service_type"] = stype
    out["fields"]["xid"] = xid
    svc_names = {1: "Get", 2: "Set", 3: "Identify", 4: "Hello", 5: "Reserved"}
    out["fields"]["service_name"] = svc_names.get(sid, str(sid))
    if sid == 2:
        out["risks"].append("PN-DCP Set — can overwrite name/IP (CRITICAL if unauth)")
    if sid == 3:
        out["risks"].append("PN-DCP Identify — discovery / recon")
    out["ok"] = True
    out["summary"] = f"PROFINET-DCP {out['fields']['service_name']} xid=0x{xid:08X}"
    return out

_DECODERS = {
    "modbus-tcp": decode_modbus, "modbus": decode_modbus,
    "dnp3": decode_dnp3,
    "s7comm": decode_s7, "s7": decode_s7, "s7comm-plus": decode_s7,
    "enip-cip": decode_enip, "enip": decode_enip, "cip": decode_enip,
    "bacnet": decode_bacnet,
    "opcua": decode_opcua, "opc-ua": decode_opcua,
    "iec104": decode_iec104, "iec-104": decode_iec104,
    "profinet": decode_profinet_dcp, "pn-dcp": decode_profinet_dcp,
}

def auto_decode(data: bytes) -> Dict[str, Any]:
    """Heuristic protocol detection from raw bytes."""
    if not data:
        return {"protocol": "unknown", "ok": False, "error": "empty", "fields": {}, "risks": []}
    # Magic / signature based
    if len(data) >= 2 and data[0] == 0x05 and data[1] == 0x64:
        return decode_dnp3(data)
    if len(data) >= 1 and data[0] == 0x68:
        return decode_iec104(data)
    if len(data) >= 1 and data[0] == 0x81:
        return decode_bacnet(data)
    if len(data) >= 3 and data[0:3] in (b"HEL", b"ACK", b"ERR", b"MSG", b"OPN", b"CLO", b"RHE"):
        return decode_opcua(data)
    if len(data) >= 4 and data[0] == 0x03 and data[1] == 0x00:
        return decode_s7(data)
    if len(data) >= 8 and _u16be(data, 2) == 0:  # Modbus protocol id
        return decode_modbus(data)
    if len(data) >= 24 and _u16le(data, 0) in (0x0001, 0x0004, 0x0063, 0x0065, 0x006F, 0x0070):
        return decode_enip(data)
    # Try each decoder and pick the one that sets ok with fewest risks of 'error'
    best = None
    for name, fn in (("modbus-tcp", decode_modbus), ("enip-cip", decode_enip),
                     ("s7comm", decode_s7), ("bacnet", decode_bacnet),
                     ("dnp3", decode_dnp3), ("iec104", decode_iec104),
                     ("opcua", decode_opcua), ("profinet", decode_profinet_dcp)):
        try:
            r = fn(data)
        except Exception:
            continue
        if r.get("ok"):
            best = r
            break
    if best:
        return best
    return {"protocol": "unknown", "ok": False, "error": "No decoder matched",
            "fields": {"first_bytes": data[:16].hex()}, "risks": []}

def decode_packet(data: bytes, force: Optional[str] = None) -> Dict[str, Any]:
    try:
        if force:
            key = identify_by_name(force) or force.lower().strip()
            fn = _DECODERS.get(key) or _DECODERS.get(force.lower())
            if fn:
                return fn(data)
        return auto_decode(data)
    except Exception as e:
        return {"protocol": "error", "ok": False, "error": str(e),
                "fields": {}, "risks": []}
