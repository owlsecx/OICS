from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from .identity_constants import __author__, __version__, __website__
from .attack_ics import ATTACK_ICS, ATTACK_TECHNIQUES, IEC_62443, NIST_800_82, PURDUE_LEVELS
from .audit_rules import audit_inventory
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, load_config, save_config
from .default_creds import DEFAULT_CREDS
from .demo_generator import demo_report
from .finding_model import SEVERITIES
from .inventory_parsers import _as_bool, load_inventory
from .packet_decoders import decode_packet
from .parsers_hex import identify_by_port, lookup_protocol, parse_hex_blob, parse_port_list
from .protocol_kb import BACNET_SERVICES, CIP_SERVICES, DNP3_FC, IEC104_TYPEIDS, MODBUS_FC, PROTOCOLS, S7_FUNCTIONS
from .report_renderers import list_protocols_text, offer_clipboard, offer_export, offer_save, render_decode, render_protocol_card, render_report, report_to_txt
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, spinner, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {"report": None, "decode": None}

def module_audit_inventory() -> None:
    print_header("OT Asset Inventory Audit")
    hint("CSV/JSON inventory — aliases ok (vendor, model, firmware, protocols, ports…)")
    hint("OICS never contacts devices — offline analysis only.")
    print()
    path = ask("Inventory file path")
    if not path:
        warn("Cancelled."); return
    assets, warnings = load_inventory(path)
    for w in warnings:
        warn(w)
    if not assets:
        err("No assets loaded."); return
    ok(f"Loaded {len(assets)} asset(s)")
    report = spinner(audit_inventory, assets, label="auditing inventory")
    _LAST["report"] = report
    render_report(report, min_severity=str(CONFIG.get("min_severity", "info")))
    offer_export(report, label="inventory")
    offer_clipboard(report_to_txt(report))

def module_demo() -> None:
    print_header("Demo — Insecure Sample Plant")
    hint("Generates a realistic OT inventory with intentional weaknesses and audits it.")
    report = spinner(demo_report, label="running demo audit")
    _LAST["report"] = report
    render_report(report)
    offer_export(report, label="demo")

def module_identify_ports() -> None:
    print_header("Protocol Identification (ports)")
    hint("Enter ports like: 502, 102/tcp, udp/20000, 44818")
    raw = ask("Port list")
    if not raw:
        return
    ports = parse_port_list(raw)
    if not ports:
        err("No valid ports parsed."); return
    rows = []
    for p in ports:
        hits = identify_by_port(p["proto"], p["port"])
        if hits:
            for h in hits:
                auth = h.get("auth")
                enc = h.get("encrypt")
                rows.append([
                    f"{p['proto']}/{p['port']}", h["name"],
                    color("no", C.RED) if auth is False else str(auth),
                    color("no", C.RED) if enc is False else str(enc),
                    str(h.get("security_level")),
                ])
        else:
            rows.append([f"{p['proto']}/{p['port']}", color("unknown", C.DIM),
                         "—", "—", "—"])
    table(["Port", "Protocol", "Auth", "Encrypt", "SL"], rows)
    print()
    # Also emit findings-style notes
    for p in ports:
        for h in identify_by_port(p["proto"], p["port"]):
            if h.get("auth") is False:
                warn(f"{h['name']} on {p['proto']}/{p['port']} — no built-in authentication")
            if h.get("write_capable"):
                info(f"{h['name']} is write-capable — protect engineering access")

def module_identify_name() -> None:
    print_header("Protocol Lookup")
    q = ask("Protocol name / alias / port")
    if not q:
        return
    hits = lookup_protocol(q)
    if not hits:
        err(f"No match for '{q}'"); return
    for h in hits:
        render_protocol_card(h, key=h.get("key", ""))

def module_decode() -> None:
    print_header("Offline Packet / Banner Decode")
    hint("Paste hex (raw, spaced, 0x-prefixed, or hexdump). Empty line to finish.")
    hint("Or enter a file path starting with @ (e.g. @/tmp/pkt.hex)")
    print()
    first = ask("Hex or @file")
    if not first:
        return
    if first.startswith("@"):
        try:
            text = Path(first[1:]).expanduser().read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            err(str(e)); return
    else:
        lines = [first]
        info("Paste more hex (blank line ends):")
        while True:
            try:
                ln = input("  ")
            except EOFError:
                break
            if not ln.strip():
                break
            lines.append(ln)
        text = "\n".join(lines)
    data = parse_hex_blob(text)
    if not data:
        err("No hex bytes parsed."); return
    ok(f"Parsed {len(data)} byte(s)")
    force = ask("Force protocol (blank = auto)", "")
    result = decode_packet(data, force=force or None)
    _LAST["decode"] = result
    render_decode(result)
    # Map risks to findings briefly
    if result.get("risks"):
        section("Suggested ATT&CK mapping")
        for r in result["risks"]:
            print(f"  │ {r}")
    txt = json.dumps(result, indent=2, default=str)
    if confirm("Export decode JSON?", False):
        offer_save(txt, f"oics-decode-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json",
                   ask_first=False)

def module_kb() -> None:
    print_header("ICS Protocol Knowledge Base")
    print(list_protocols_text())
    print()
    q = ask("Show details for (key / blank to skip)", "")
    if q:
        hits = lookup_protocol(q)
        for h in hits:
            render_protocol_card(h, key=h.get("key", ""))

def module_function_codes() -> None:
    print_header("Function / Service Code Reference")
    opts = {
        "1": "Modbus function codes",
        "2": "DNP3 application functions",
        "3": "CIP services",
        "4": "S7 functions",
        "5": "IEC-104 TypeIDs",
        "6": "BACnet services",
    }
    ch = menu_choice(opts)
    if not ch:
        return
    mapping = {
        "1": ("Modbus", MODBUS_FC, lambda k: str(k)),
        "2": ("DNP3", DNP3_FC, lambda k: str(k)),
        "3": ("CIP", CIP_SERVICES, lambda k: f"0x{k:02X}"),
        "4": ("S7", {f"{a:02X}/{b:02X}": v for (a, b), v in S7_FUNCTIONS.items()},
              lambda k: str(k)),
        "5": ("IEC-104", IEC104_TYPEIDS, lambda k: str(k)),
        "6": ("BACnet", BACNET_SERVICES, lambda k: f"0x{k:02X}" if isinstance(k, int) else str(k)),
    }
    title, table_data, fmt = mapping[ch]
    section(title)
    rows = []
    for k, meta in table_data.items():
        rows.append([fmt(k), meta.get("name", ""),
                     meta.get("access", meta.get("dir", "")),
                     meta.get("risk", "")])
    table(["Code", "Name", "Access", "Risk"], rows)

def module_attack() -> None:
    print_header("MITRE ATT&CK for ICS Reference")
    rows = [[k, v["name"]] for k, v in sorted(ATTACK_ICS.items())]
    table(["Tactic", "Name"], rows)
    print()
    section("Selected techniques")
    for tid in ("T0812", "T0855", "T0883", "T0843", "T0866", "T0836", "T0859"):
        print(f"  │ {color(tid, C.CYAN)}  {ATTACK_TECHNIQUES.get(tid, '')}")
    print()
    section("NIST SP 800-82r3 anchors used by OICS")
    for k in ("5.1", "5.2", "5.3", "6.2.1", "6.4", "AP.1", "AP.3", "AP.9"):
        print(f"  │ {k:<8} {NIST_800_82.get(k, '')}")
    print()
    section("IEC 62443-3-3 SRs commonly cited")
    for k in ("SR 1.1", "SR 1.13", "SR 3.1", "SR 4.1", "SR 5.1", "SR 5.2", "SR 7.3"):
        print(f"  │ {k:<10} {IEC_62443.get(k, '')}")

def module_creds() -> None:
    print_header("Default Credentials Reference (offline)")
    warn("Informational only — verify legally on assets you own / are authorized for.")
    rows = []
    for dc in DEFAULT_CREDS:
        rows.append([dc["vendor"], dc["product"][:22],
                     dc["user"] or "—", dc["password"] or "—"])
    table(["Vendor", "Product", "User", "Password"], rows, max_col=24)
    print()
    hint("OICS flags assets whose vendor matches this list during inventory audit.")

def module_purdue() -> None:
    print_header("Purdue Model / Zone Reference")
    for lvl, desc in PURDUE_LEVELS.items():
        print(f"  │ {color(str(lvl), C.CYAN):<6} {desc}")
    print()
    hint("OICS treats ICS protocols at Level ≥4 and IT-labelled zones as findings.")

def module_last_report() -> None:
    print_header("Last Report")
    rep = _LAST.get("report")
    if not rep:
        warn("No report in memory — run an audit or demo first.")
        return
    render_report(rep)
    offer_export(rep, label="last")

def module_settings() -> None:
    print_header("Settings")
    cfg = CONFIG
    print(f"  │ save_dir         : {cfg.get('save_dir')}")
    print(f"  │ min_severity    : {cfg.get('min_severity')}")
    print(f"  │ firmware_max_age : {cfg.get('firmware_max_age')} years")
    print(f"  │ show_pass        : {cfg.get('show_pass')}")
    print(f"  │ clipboard        : {cfg.get('clipboard')}")
    print(f"  │ default_format   : {cfg.get('default_format')}")
    print(f"  │ config file      : {_CONFIG_FILE}")
    print()
    if not confirm("Modify settings?", False):
        return
    sd = ask("save_dir", str(cfg.get("save_dir", "")))
    if sd:
        cfg["save_dir"] = sd
    ms = ask("min_severity (critical|high|medium|low|info)", str(cfg.get("min_severity")))
    if ms.lower() in SEVERITIES:
        cfg["min_severity"] = ms.lower()
    fa = ask("firmware_max_age years", str(cfg.get("firmware_max_age")))
    try:
        cfg["firmware_max_age"] = max(1, min(30, int(fa)))
    except ValueError:
        pass
    sp = ask("show_pass (true/false)", str(cfg.get("show_pass")).lower())
    b = _as_bool(sp)
    if b is not None:
        cfg["show_pass"] = b
    cb = ask("clipboard (true/false)", str(cfg.get("clipboard")).lower())
    b = _as_bool(cb)
    if b is not None:
        cfg["clipboard"] = b
    if save_config(cfg):
        ok("Settings saved.")
    CONFIG.clear()
    CONFIG.update(load_config())

def module_about() -> None:
    print_header("About OICS")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"License : GPL-3.0")
    print()
    section("What OICS does")
    hint("Offline ICS/SCADA/OT security auditor & protocol intelligence")
    hint("Protocol KB, packet hex decode, inventory risk audit")
    hint("MITRE ATT&CK for ICS + NIST 800-82 + IEC 62443 mapping")
    hint("Risk grade A+…F with remediation guidance")
    print()
    section("What OICS never does")
    warn("No live scanning, no packet injection, no device login attempts")
    warn("100% read-only and offline — paste data in, get analysis out")
    print()
    section("Knowledge base stats")
    print(f"  │ Protocols          : {len(PROTOCOLS)}")
    print(f"  │ Default-cred refs  : {len(DEFAULT_CREDS)}")
    print(f"  │ ATT&CK ICS tactics : {len(ATTACK_ICS)}")
    print(f"  │ ATT&CK techniques  : {len(ATTACK_TECHNIQUES)}")
    print(f"  │ IEC 62443 SRs      : {len(IEC_62443)}")
