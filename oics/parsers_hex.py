from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .config import CONFIG
from .protocol_kb import PROTOCOLS, _PORT_INDEX

# ═══════════════════════════════════════════════════════════════
# HEX / BANNER / PORT PARSERS (tolerant, never raise)
# ═══════════════════════════════════════════════════════════════


_HEX_CLEAN_RE = re.compile(r"[^0-9A-Fa-f]")
_HEXDUMP_RE = re.compile(
    r"(?:^|\n)\s*(?:0x)?[0-9A-Fa-f]{2,8}\s*[:\|]\s*((?:[0-9A-Fa-f]{2}\s+){1,32})",
    re.M,
)
_PORT_TOKEN_RE = re.compile(
    r"(?i)\b(?:tcp|udp|sctp)?\s*[/:]?\s*(\d{1,5})\b|\b(\d{1,5})\s*/\s*(tcp|udp|sctp)\b"
)

def parse_hex_blob(text: str, max_bytes: Optional[int] = None) -> bytes:
    """Accept raw hex, 0x-prefixed, colon/space separated, or hexdump-style."""
    if not text:
        return b""
    limit = max_bytes if max_bytes is not None else int(CONFIG.get("max_hex_bytes", 65536))
    # Prefer hexdump extraction if present
    chunks: List[str] = []
    for m in _HEXDUMP_RE.finditer(text):
        chunks.append(m.group(1))
    if chunks:
        cleaned = _HEX_CLEAN_RE.sub("", "".join(chunks))
    else:
        # Strip common prefixes / separators
        cleaned = text.replace("0x", "").replace("0X", "")
        cleaned = _HEX_CLEAN_RE.sub("", cleaned)
    if len(cleaned) % 2:
        cleaned = cleaned[:-1]  # drop trailing nibble rather than crash
    cleaned = cleaned[: limit * 2]
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        return b""

def parse_port_list(text: str) -> List[Dict[str, Any]]:
    """Parse free-form port lists like '502, 102/tcp, udp/20000, 44818'."""
    results: List[Dict[str, Any]] = []
    seen = set()
    if not text:
        return results
    for raw in re.split(r"[,;\s]+", text.strip()):
        if not raw:
            continue
        proto = "tcp"
        port = None
        m = re.match(r"(?i)^(tcp|udp|sctp)[/:](\d{1,5})$", raw)
        if m:
            proto, port = m.group(1).lower(), int(m.group(2))
        else:
            m = re.match(r"(?i)^(\d{1,5})[/: ]?(tcp|udp|sctp)?$", raw)
            if m:
                port = int(m.group(1))
                if m.group(2):
                    proto = m.group(2).lower()
        if port is None or not (1 <= port <= 65535):
            continue
        key = (proto, port)
        if key in seen:
            continue
        seen.add(key)
        results.append({"proto": proto, "port": port})
    return results

def identify_by_port(proto: str, port: int) -> List[Dict[str, Any]]:
    keys = _PORT_INDEX.get((proto.lower(), int(port)), [])
    out = []
    for k in keys:
        meta = PROTOCOLS[k]
        out.append({"key": k, **{f: meta[f] for f in
            ("name", "auth", "encrypt", "integrity", "write_capable",
             "security_level", "notes", "attack_tactics", "common_cves",
             "standards", "transport")}})
    return out

def identify_by_name(name: str) -> Optional[str]:
    n = (name or "").strip().lower()
    if not n:
        return None
    if n in PROTOCOLS:
        return n
    for k, meta in PROTOCOLS.items():
        if n == meta["name"].lower():
            return k
        for a in meta.get("aliases", []):
            if n == a.lower() or n in a.lower() or a.lower() in n:
                return k
    return None

def lookup_protocol(query: str) -> List[Dict[str, Any]]:
    """Flexible protocol lookup by key, alias, or port number."""
    q = (query or "").strip()
    if not q:
        return []
    # port?
    m = re.match(r"(?i)^(tcp|udp)?[/:]?(\d{1,5})$", q)
    if m:
        proto = (m.group(1) or "tcp").lower()
        return identify_by_port(proto, int(m.group(2)))
    key = identify_by_name(q)
    if key:
        meta = PROTOCOLS[key]
        return [{"key": key, **meta}]
    # substring search
    hits = []
    ql = q.lower()
    for k, meta in PROTOCOLS.items():
        blob = " ".join([k, meta["name"]] + list(meta.get("aliases", []))).lower()
        if ql in blob:
            hits.append({"key": k, **meta})
    return hits
