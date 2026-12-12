from __future__ import annotations

from typing import Any, Dict, List, Optional

from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, _letter

# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════


def compute_grade(findings: List[Dict[str, str]],
                  assets: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    actionable = [f for f in findings if f.get("severity") not in ("pass",)]
    score = 100.0
    counts = {s: 0 for s in SEVERITIES}
    for f in actionable:
        sev = f.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
        score -= _SEV_PENALTY.get(sev, 0)
    # Caps
    if counts.get("critical", 0) >= 1:
        score = min(score, 55)
    if counts.get("critical", 0) >= 3:
        score = min(score, 40)
    if counts.get("high", 0) >= 5:
        score = min(score, 60)
    score = max(0.0, min(100.0, score))
    letter = _letter(score)
    # Category subscores
    cats = {}
    for f in actionable:
        cats.setdefault(f.get("category", "general"), []).append(f)
    subscores = {}
    for cat, fl in cats.items():
        s = 100
        for f in fl:
            s -= _SEV_PENALTY.get(f.get("severity", "info"), 0)
        subscores[cat] = max(0, min(100, s))
    return {
        "score": round(score, 1),
        "grade": letter,
        "counts": counts,
        "subscores": subscores,
        "actionable": len(actionable),
        "assets": len(assets or []),
    }

def filter_findings(findings: List[Dict[str, str]], min_severity: str = "info",
                    show_pass: bool = False) -> List[Dict[str, str]]:
    min_rank = _SEV_RANK.get((min_severity or "info").lower(), 0)
    out = []
    for f in findings:
        sev = f.get("severity", "info")
        if sev == "pass" and not show_pass:
            continue
        if _SEV_RANK.get(sev, 0) >= min_rank or sev == "pass":
            if sev == "pass" and not show_pass:
                continue
            if sev != "pass" and _SEV_RANK.get(sev, 0) < min_rank:
                continue
            out.append(f)
    # Actually simpler:
    out = []
    for f in findings:
        sev = f.get("severity", "info")
        if sev == "pass":
            if show_pass:
                out.append(f)
            continue
        if _SEV_RANK.get(sev, 0) >= min_rank:
            out.append(f)
    return out
