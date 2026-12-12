from __future__ import annotations

import argparse
import io
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __version__
from .audit_rules import audit_inventory
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .default_creds import DEFAULT_CREDS
from .demo_generator import demo_report
from .finding_model import _SEV_RANK
from .inventory_parsers import load_inventory
from .packet_decoders import decode_packet
from .parsers_hex import identify_by_port, lookup_protocol, parse_hex_blob, parse_port_list
from .report_renderers import list_protocols_text, list_rules_text, render_decode, render_protocol_card, render_report, report_to_csv, report_to_json, report_to_md, report_to_sarif, report_to_txt
from .scoring import filter_findings

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OICS --demo                              self-test with sample OT plant
  OICS --path inventory.csv                audit an asset inventory
  OICS --path plant.json --format sarif -o out.sarif
  OICS --path plant.csv --min-severity high --fail-on critical
  OICS --protocol-identify 502,102,44818,20000
  OICS --decode-hex 00010000000601030000000A --force modbus
  OICS --decode-file pkt.hex
  OICS --lookup opcua
  OICS --list-protocols
  OICS --list-rules
  OICS --demo --format md -o demo.md
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _format_report(report: Dict[str, Any], fmt: str) -> str:
    fmt = (fmt or "txt").lower()
    if fmt in ("md", "markdown"):
        return report_to_md(report)
    if fmt == "json":
        return report_to_json(report)
    if fmt == "csv":
        return report_to_csv(report)
    if fmt == "sarif":
        return report_to_sarif(report)
    return report_to_txt(report)

def _apply_min_severity(report: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    rep = dict(report)
    rep["findings"] = filter_findings(report.get("findings") or [], min_sev, False)
    return rep

def _fail_rc(report: Dict[str, Any], fail_on: Optional[str]) -> int:
    if not fail_on:
        return 0
    threshold = fail_on.lower().strip()
    if threshold not in _SEV_RANK:
        return 0
    want = _SEV_RANK[threshold]
    for f in report.get("findings") or []:
        sev = f.get("severity", "info")
        if sev == "pass":
            continue
        if _SEV_RANK.get(sev, 0) >= want:
            print(f"[FAIL] finding at/above {threshold}: {f.get('title')}",
                  file=sys.stderr)
            return 2
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    global CONFIG
    parser = argparse.ArgumentParser(
        prog="OICS", epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=("OICS — ICS/SCADA/OT offline security auditor & protocol "
                     "intelligence (read-only, never touches live devices)"))
    parser.add_argument("--path", "-p", metavar="FILE",
                        help="OT asset inventory (CSV or JSON)")
    parser.add_argument("--demo", action="store_true",
                        help="generate sample insecure plant inventory and audit it")
    parser.add_argument("--protocol-identify", metavar="PORTS",
                        help="identify ICS protocols from a port list")
    parser.add_argument("--lookup", metavar="QUERY",
                        help="look up a protocol by name, alias, or port")
    parser.add_argument("--decode-hex", metavar="HEX",
                        help="decode a hex blob (Modbus/DNP3/S7/ENIP/…)")
    parser.add_argument("--decode-file", metavar="FILE",
                        help="decode hex from a file ('-' = stdin)")
    parser.add_argument("--force", metavar="PROTO",
                        help="force decoder protocol for --decode-*")
    parser.add_argument("--list-protocols", action="store_true",
                        help="print protocol knowledge base")
    parser.add_argument("--list-rules", action="store_true",
                        help="print audit rule check IDs")
    parser.add_argument("--list-creds", action="store_true",
                        help="print default-credentials reference")
    parser.add_argument("--min-severity", metavar="SEV",
                        choices=["critical", "high", "medium", "low", "info"],
                        help="drop findings below this severity")
    parser.add_argument("--fail-on", metavar="SEV",
                        choices=["critical", "high", "medium", "low", "info"],
                        help="exit 2 if any finding ≥ severity (CI gate)")
    parser.add_argument("--format", "-f", metavar="FMT",
                        choices=["txt", "md", "markdown", "json", "csv", "sarif"],
                        help="report format (default txt)")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write report to file")
    parser.add_argument("--json", action="store_true",
                        help="shortcut for --format json")
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colours")
    parser.add_argument("--show-pass", action="store_true",
                        help="include pass findings in output")
    parser.add_argument("--firmware-max-age", type=int, metavar="YEARS",
                        help="years before firmware counts as outdated")
    parser.add_argument("--version", action="version",
                        version=f"OICS {__version__}")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
        os.environ["NO_COLOR"] = "1"
    if args.firmware_max_age:
        CONFIG["firmware_max_age"] = max(1, min(30, args.firmware_max_age))
    if args.show_pass:
        CONFIG["show_pass"] = True
    min_sev = args.min_severity or str(CONFIG.get("min_severity", "info"))
    fmt = "json" if args.json else (args.format or CONFIG.get("default_format") or "txt")

    # ── list modes ──
    if args.list_protocols:
        return _emit(list_protocols_text(), args.output)
    if args.list_rules:
        return _emit(list_rules_text(), args.output)
    if args.list_creds:
        buf = io.StringIO()
        buf.write("vendor,product,user,password,note\n")
        for dc in DEFAULT_CREDS:
            buf.write(f"{dc['vendor']},{dc['product']},{dc['user']},"
                      f"{dc['password']},{dc['note']}\n")
        return _emit(buf.getvalue(), args.output)

    # ── protocol identify ──
    if args.protocol_identify is not None:
        ports = parse_port_list(args.protocol_identify)
        if not ports:
            print("[ERROR] no valid ports", file=sys.stderr); return 1
        rows = []
        for p in ports:
            hits = identify_by_port(p["proto"], p["port"])
            if not hits:
                rows.append({"port": f"{p['proto']}/{p['port']}", "protocol": None})
            for h in hits:
                rows.append({
                    "port": f"{p['proto']}/{p['port']}",
                    "key": h["key"], "name": h["name"],
                    "auth": h.get("auth"), "encrypt": h.get("encrypt"),
                    "security_level": h.get("security_level"),
                    "write_capable": h.get("write_capable"),
                    "notes": h.get("notes"),
                })
        if fmt == "json" or args.output:
            return _emit(json.dumps(rows, indent=2, default=str), args.output)
        for r in rows:
            if r.get("name"):
                print(f"{r['port']:<14} {r['name']:<28} auth={r.get('auth')}  "
                      f"enc={r.get('encrypt')}  SL={r.get('security_level')}")
            else:
                print(f"{r['port']:<14} (unknown)")
        return 0

    # ── lookup ──
    if args.lookup is not None:
        hits = lookup_protocol(args.lookup)
        if not hits:
            print(f"[ERROR] no match for {args.lookup!r}", file=sys.stderr); return 1
        if fmt == "json" or args.output:
            return _emit(json.dumps(hits, indent=2, default=str), args.output)
        for h in hits:
            render_protocol_card(h, key=h.get("key", ""))
        return 0

    # ── decode ──
    if args.decode_hex is not None or args.decode_file is not None:
        if args.decode_file is not None:
            try:
                if args.decode_file == "-":
                    text = sys.stdin.read()
                else:
                    text = Path(args.decode_file).expanduser().read_text(
                        encoding="utf-8", errors="replace")
            except OSError as e:
                print(f"[ERROR] {e}", file=sys.stderr); return 1
        else:
            text = args.decode_hex or ""
        data = parse_hex_blob(text)
        if not data:
            print("[ERROR] no hex bytes parsed", file=sys.stderr); return 1
        result = decode_packet(data, force=args.force)
        if fmt == "json" or args.output:
            return _emit(json.dumps(result, indent=2, default=str), args.output)
        render_decode(result)
        return 0 if result.get("ok") else 1

    # ── audit path / demo ──
    report: Optional[Dict[str, Any]] = None
    if args.demo:
        report = demo_report()
    elif args.path:
        assets, warnings = load_inventory(args.path)
        for w in warnings:
            print(f"[WARN] {w}", file=sys.stderr)
        if not assets:
            print("[ERROR] no assets loaded", file=sys.stderr); return 1
        report = audit_inventory(assets)
    else:
        parser.print_help()
        return 0

    assert report is not None
    # Filter for display / export
    view = _apply_min_severity(report, min_sev)
    rc = 0
    if args.output or fmt not in ("txt",):
        rc = _emit(_format_report(view if fmt != "json" else report, fmt), args.output)
    else:
        render_report(report, min_severity=min_sev, verbose=True)
    gate = _fail_rc(report, args.fail_on)
    return gate or rc
