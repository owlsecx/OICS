from __future__ import annotations

import csv
import io
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from .identity_constants import __version__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR
from .finding_model import SEVERITIES, _SEV_RANK, grade_color, sev_label
from .protocol_kb import PROTOCOLS
from .scoring import filter_findings
from .ui_primitives import err, info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# REPORT RENDERERS
# ═══════════════════════════════════════════════════════════════


def render_protocol_card(meta: Dict[str, Any], key: str = "") -> None:
    section(meta.get("name") or key)
    print(f"  │ Key          : {color(key or meta.get('key',''), C.CYAN)}")
    ports = meta.get("ports") or {}
    port_s = []
    for t, lst in ports.items():
        for p in lst:
            port_s.append(f"{t}/{p}")
    print(f"  │ Ports        : {', '.join(port_s) or '—'}")
    print(f"  │ Transport    : {meta.get('transport','—')}")
    print(f"  │ Auth         : {meta.get('auth')}")
    print(f"  │ Encrypt      : {meta.get('encrypt')}")
    print(f"  │ Integrity    : {meta.get('integrity')}")
    print(f"  │ Write-capable: {meta.get('write_capable')}")
    print(f"  │ Security lvl : {meta.get('security_level')}")
    print(f"  │ Standards    : {', '.join(meta.get('standards') or [])}")
    print(f"  │ ATT&CK ICS   : {', '.join(meta.get('attack_tactics') or [])}")
    if meta.get("common_cves"):
        print(f"  │ CVE classes  :")
        for c in meta["common_cves"]:
            print(f"  │   • {c}")
    if meta.get("notes"):
        wrap_print(meta["notes"], indent=4, clr=C.DIM)

def render_decode(result: Dict[str, Any]) -> None:
    print_header(f"Packet Decode — {result.get('protocol','?')}")
    if result.get("error"):
        err(result["error"])
    if result.get("summary"):
        ok(result["summary"])
    section("Fields")
    for k, v in (result.get("fields") or {}).items():
        print(f"  │ {k:<22} {v}")
    if result.get("risks"):
        section("Risk Indicators")
        for r in result["risks"]:
            warn(r)

def render_findings(findings: List[Dict[str, str]], show_pass: bool = False,
                    min_severity: str = "info") -> None:
    ff = filter_findings(findings, min_severity, show_pass)
    if not ff:
        ok("No findings at this severity threshold.")
        return
    rows = []
    for f in ff:
        rows.append([
            sev_label(f.get("severity", "info")),
            f.get("asset", "")[:18],
            f.get("category", "")[:12],
            (f.get("title") or "")[:42],
        ])
    table(["Severity", "Asset", "Category", "Title"], rows, max_col=44)
    print()
    for f in ff:
        if f.get("severity") == "pass":
            continue
        print(f"  {sev_label(f.get('severity','info'))} {color(f.get('title',''), C.WHITE)}")
        if f.get("asset"):
            print(f"       asset   : {f['asset']}")
        if f.get("detail"):
            wrap_print(f["detail"], indent=7)
        if f.get("attack_ics"):
            print(f"       ATT&CK  : {color(f['attack_ics'], C.MAGENTA)}")
        if f.get("nist"):
            print(f"       NIST    : {f['nist']}")
        if f.get("iec62443"):
            print(f"       62443   : {f['iec62443']}")
        if f.get("remediation"):
            print(f"       {color('fix →', C.GREEN)} ", end="")
            wrap_print(f["remediation"], indent=0)
        print()

def render_grade(report: Dict[str, Any]) -> None:
    g = report.get("grade") or {}
    letter = g.get("grade", "?")
    score = g.get("score", 0)
    print()
    print(f"  {color('┌──────────────┐', C.CYAN)}")
    print(f"  {color('│', C.CYAN)}  Grade  {color(f'{letter:>3}', grade_color(letter) + C.BOLD)}  {color('│', C.CYAN)}")
    print(f"  {color('│', C.CYAN)}  Score {color(f'{score:5.1f}', C.WHITE + C.BOLD)}  {color('│', C.CYAN)}")
    print(f"  {color('└──────────────┘', C.CYAN)}")
    counts = g.get("counts") or {}
    section("Finding counts")
    for sev in SEVERITIES:
        if sev == "pass":
            continue
        n = counts.get(sev, 0)
        if n:
            print(f"  │ {sev_label(sev)} {n}")
    if g.get("subscores"):
        section("Category subscores")
        for cat, sc in sorted(g["subscores"].items(), key=lambda x: x[1]):
            bar = score_bar(sc)
            print(f"  │ {cat:<16} {bar} {sc}")

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    return color("█" * filled + "░" * (width - filled), C.CYAN)

def render_report(report: Dict[str, Any], min_severity: str = "info",
                  verbose: bool = True) -> None:
    print_header(f"OICS Audit Report — {report.get('timestamp','')}")
    info(f"Assets : {report.get('asset_count', 0)}")
    info(f"Mode   : offline / read-only")
    render_grade(report)
    section("Findings")
    render_findings(report.get("findings") or [],
                    show_pass=bool(CONFIG.get("show_pass")),
                    min_severity=min_severity)
    if verbose:
        rem = top_remediations(report, 8)
        if rem:
            section("Top Remediation Priorities")
            for i, r in enumerate(rem, 1):
                print(f"  │ {i}. {sev_label(r['severity'])} {r['title']}")
                if r.get("remediation"):
                    wrap_print(r["remediation"], indent=9, clr=C.DIM)

def top_remediations(report: Dict[str, Any], n: int = 5) -> List[Dict[str, str]]:
    ff = [f for f in (report.get("findings") or [])
          if f.get("severity") not in ("pass", "info")]
    ff.sort(key=lambda f: -_SEV_RANK.get(f.get("severity", "info"), 0))
    # Deduplicate by title
    seen = set()
    out = []
    for f in ff:
        t = f.get("title", "")
        if t in seen:
            continue
        seen.add(t)
        out.append(f)
        if len(out) >= n:
            break
    return out

def report_to_txt(report: Dict[str, Any]) -> str:
    lines = []
    g = report.get("grade") or {}
    lines.append("=" * 70)
    lines.append(f"OICS — ICS/SCADA/OT Offline Security Audit  v{__version__}")
    lines.append(f"Timestamp : {report.get('timestamp')}")
    lines.append(f"Assets    : {report.get('asset_count')}")
    lines.append(f"Grade     : {g.get('grade')} ({g.get('score')}/100)")
    lines.append("=" * 70)
    counts = g.get("counts") or {}
    lines.append("Counts: " + ", ".join(f"{s}={counts.get(s,0)}" for s in SEVERITIES if s != "pass"))
    lines.append("")
    lines.append("FINDINGS")
    lines.append("-" * 70)
    for f in report.get("findings") or []:
        if f.get("severity") == "pass":
            continue
        lines.append(f"[{f.get('severity','').upper():8}] {f.get('title','')}")
        lines.append(f"  asset   : {f.get('asset','')}")
        lines.append(f"  category: {f.get('category','')} / {f.get('check','')}")
        if f.get("detail"):
            lines.append(f"  detail  : {f['detail']}")
        if f.get("attack_ics"):
            lines.append(f"  ATT&CK  : {f['attack_ics']}")
        if f.get("nist"):
            lines.append(f"  NIST    : {f['nist']}")
        if f.get("iec62443"):
            lines.append(f"  62443   : {f['iec62443']}")
        if f.get("remediation"):
            lines.append(f"  fix     : {f['remediation']}")
        lines.append("")
    lines.append("REMEDIATION PRIORITIES")
    lines.append("-" * 70)
    for i, r in enumerate(top_remediations(report, 10), 1):
        lines.append(f"{i}. [{r.get('severity')}] {r.get('title')}")
        if r.get("remediation"):
            lines.append(f"   → {r['remediation']}")
    lines.append("")
    lines.append(f"Generated by OICS {__version__} — {__website__}")
    lines.append("Strictly offline / read-only. No live devices were contacted.")
    return "\n".join(lines)

def report_to_md(report: Dict[str, Any]) -> str:
    g = report.get("grade") or {}
    lines = [
        f"# OICS Audit Report",
        f"",
        f"**Version:** {__version__}  ",
        f"**Timestamp:** {report.get('timestamp')}  ",
        f"**Assets:** {report.get('asset_count')}  ",
        f"**Grade:** `{g.get('grade')}` ({g.get('score')}/100)  ",
        f"",
        f"## Finding counts",
        f"",
        f"| Severity | Count |",
        f"|----------|------:|",
    ]
    for s in SEVERITIES:
        if s == "pass":
            continue
        lines.append(f"| {s} | {(g.get('counts') or {}).get(s, 0)} |")
    lines += ["", "## Findings", ""]
    for f in report.get("findings") or []:
        if f.get("severity") == "pass":
            continue
        lines.append(f"### [{f.get('severity','').upper()}] {f.get('title','')}")
        lines.append(f"")
        lines.append(f"- **Asset:** {f.get('asset','')}")
        lines.append(f"- **Category:** {f.get('category','')} / `{f.get('check','')}`")
        if f.get("detail"):
            lines.append(f"- **Detail:** {f['detail']}")
        if f.get("attack_ics"):
            lines.append(f"- **ATT&CK for ICS:** `{f['attack_ics']}`")
        if f.get("nist"):
            lines.append(f"- **NIST 800-82:** {f['nist']}")
        if f.get("iec62443"):
            lines.append(f"- **IEC 62443:** {f['iec62443']}")
        if f.get("remediation"):
            lines.append(f"- **Remediation:** {f['remediation']}")
        lines.append("")
    lines += ["## Top remediations", ""]
    for i, r in enumerate(top_remediations(report, 10), 1):
        lines.append(f"{i}. **[{r.get('severity')}]** {r.get('title')} — {r.get('remediation','')}")
    lines += ["", "---", f"*OICS {__version__} — offline / read-only — {__website__}*"]
    return "\n".join(lines)

def report_to_json(report: Dict[str, Any]) -> str:
    def _default(o: Any) -> Any:
        if isinstance(o, Path):
            return str(o)
        return str(o)
    return json.dumps(report, indent=2, default=_default)

def report_to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "category", "check", "asset", "title", "detail",
                "remediation", "attack_ics", "nist", "iec62443", "evidence"])
    for f in report.get("findings") or []:
        if f.get("severity") == "pass":
            continue
        w.writerow([f.get(k, "") for k in
                    ("severity", "category", "check", "asset", "title", "detail",
                     "remediation", "attack_ics", "nist", "iec62443", "evidence")])
    return buf.getvalue()

def report_to_sarif(report: Dict[str, Any]) -> str:
    """SARIF 2.1.0 for CI consumption."""
    rules = {}
    results = []
    for f in report.get("findings") or []:
        if f.get("severity") == "pass":
            continue
        rule_id = f.get("check") or "oics-finding"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.get("title") or rule_id,
                "shortDescription": {"text": f.get("title") or rule_id},
                "fullDescription": {"text": f.get("detail") or f.get("title") or ""},
                "help": {"text": f.get("remediation") or ""},
                "properties": {
                    "category": f.get("category"),
                    "attack_ics": f.get("attack_ics"),
                    "nist": f.get("nist"),
                    "iec62443": f.get("iec62443"),
                },
            }
        level = {"critical": "error", "high": "error", "medium": "warning",
                 "low": "note", "info": "note"}.get(f.get("severity", "info"), "note")
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f.get("title") or ""},
            "properties": {
                "severity": f.get("severity"),
                "asset": f.get("asset"),
                "evidence": f.get("evidence"),
            },
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "OICS",
                    "version": __version__,
                    "informationUri": f"https://{__website__}",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
            "properties": {
                "grade": (report.get("grade") or {}).get("grade"),
                "score": (report.get("grade") or {}).get("score"),
                "asset_count": report.get("asset_count"),
            },
        }],
    }
    return json.dumps(sarif, indent=2)

def list_protocols_text() -> str:
    lines = ["KEY                  NAME                          PORTS"]
    lines.append("-" * 70)
    for k, meta in sorted(PROTOCOLS.items()):
        ports = []
        for t, lst in (meta.get("ports") or {}).items():
            for p in lst:
                ports.append(f"{t}/{p}")
        lines.append(f"{k:<20} {meta['name']:<28} {', '.join(ports)}")
    return "\n".join(lines)

def list_rules_text() -> str:
    rules = [
        ("unauth-protocol", "Unauthenticated ICS protocol"),
        ("optional-auth-disabled", "Optional auth not enabled"),
        ("no-encryption", "Protocol provides no confidentiality"),
        ("optional-crypto-disabled", "Optional encryption not enabled"),
        ("write-on-controller", "Write-capable low-SL protocol on controller"),
        ("internet-facing-ot", "OT asset Internet-reachable"),
        ("internet-facing-host", "Host Internet-reachable"),
        ("eng-port-public", "Engineering port on public exposure"),
        ("ics-on-it-zone", "ICS protocol on IT-labelled zone"),
        ("unlabelled-zone", "OT asset missing zone label"),
        ("ics-above-l3", "ICS protocol above Purdue L3"),
        ("flat-network", "Fleet appears flat (≤1 zone)"),
        ("it-ot-same-subnet", "IT and OT share /24"),
        ("default-creds-risk", "Vendor known for default credentials"),
        ("outdated-firmware", "Firmware / patch older than threshold"),
        ("missing-firmware-info", "Firmware not recorded"),
        ("legacy-os", "Unsupported / legacy OS"),
        ("remote-access-enabled", "Remote access flagged"),
        ("no-monitoring", "Monitoring disabled"),
        ("no-backup", "No backup on critical OT role"),
        ("unknown-protocol", "Protocol not in knowledge base"),
    ]
    lines = ["CHECK ID                      DESCRIPTION"]
    lines.append("-" * 70)
    for rid, desc in rules:
        lines.append(f"{rid:<30} {desc}")
    return "\n".join(lines)
def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False
def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")

# ═══════════════════════════════════════════════════════════════
# ═══════════════════════════════════════════════════════════════
# SAVE / EXPORT HELPERS (OICS)
# ═══════════════════════════════════════════════════════════════

def offer_export(report: Dict[str, Any], label: str = "audit") -> None:
    if not report:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    print(f"  {color('[5]', C.GREEN)}  SARIF 2.1.0")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"oics-{label}-{ts}"
    if fmt == "2":
        data, ext = report_to_md(report), ".md"
    elif fmt == "3":
        data, ext = report_to_json(report), ".json"
    elif fmt == "4":
        data, ext = report_to_csv(report), ".csv"
    elif fmt == "5":
        data, ext = report_to_sarif(report), ".sarif"
    else:
        data, ext = report_to_txt(report), ".txt"
    offer_save(data, base + ext, ask_first=False)
