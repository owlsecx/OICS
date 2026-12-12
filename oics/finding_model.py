from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 22, "medium": 10, "low": 4, "info": 0, "pass": 0,
}
_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}
_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}
_GRADE_COLOR = {
    "A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
    "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD,
}

def sev_label(sev: str) -> str:
    s = (sev or "info").lower()
    return color(f"[{s.upper():8}]", _SEV_COLOR.get(s, C.WHITE))

def finding(category: str, check: str, severity: str, title: str,
            detail: str = "", remediation: str = "",
            attack_ics: str = "", nist: str = "", iec62443: str = "",
            asset: str = "", evidence: str = "") -> Dict[str, str]:
    return {
        "category": category, "check": check,
        "severity": (severity or "info").lower(),
        "title": title, "detail": detail, "remediation": remediation,
        "attack_ics": attack_ics, "nist": nist, "iec62443": iec62443,
        "asset": asset, "evidence": evidence,
    }

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def _letter(score: float) -> str:
    if score >= 97: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 50: return "E"
    return "F"
