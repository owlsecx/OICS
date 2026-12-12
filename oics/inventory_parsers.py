from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .parsers_hex import identify_by_name, identify_by_port, parse_port_list

# ═══════════════════════════════════════════════════════════════
# INVENTORY PARSERS (CSV / JSON — tolerant)
# ═══════════════════════════════════════════════════════════════


_ASSET_FIELDS = [
    "id", "name", "hostname", "ip", "mac", "vendor", "model", "firmware",
    "os", "role", "zone", "purdue", "protocols", "ports", "exposure",
    "auth", "encrypt", "last_patch", "notes", "criticality", "remote_access",
    "backup", "monitoring",
]

_FIELD_ALIASES: Dict[str, str] = {
    "asset_id": "id", "assetid": "id", "tag": "id", "device_id": "id",
    "device": "name", "asset": "name", "asset_name": "name", "devicename": "name",
    "host": "hostname", "host_name": "hostname",
    "ip_address": "ip", "address": "ip", "ipv4": "ip",
    "mac_address": "mac", "macaddr": "mac",
    "manufacturer": "vendor", "make": "vendor", "oem": "vendor",
    "type": "model", "product": "model", "device_type": "model",
    "fw": "firmware", "fw_version": "firmware", "firmware_version": "firmware",
    "version": "firmware", "sw_version": "firmware",
    "operating_system": "os", "platform": "os",
    "function": "role", "device_role": "role", "category": "role",
    "network": "zone", "segment": "zone", "vlan": "zone", "cell": "zone",
    "level": "purdue", "purdue_level": "purdue", "isa_level": "purdue",
    "protocol": "protocols", "proto": "protocols",
    "port": "ports", "open_ports": "ports", "listening": "ports",
    "internet": "exposure", "exposed": "exposure", "reachability": "exposure",
    "authentication": "auth", "authenticated": "auth",
    "encryption": "encrypt", "tls": "encrypt",
    "patched": "last_patch", "patch_date": "last_patch", "last_update": "last_patch",
    "comment": "notes", "description": "notes",
    "crit": "criticality", "cia": "criticality", "impact": "criticality",
    "vpn": "remote_access", "rdp": "remote_access", "remote": "remote_access",
    "backed_up": "backup", "monitored": "monitoring", "siem": "monitoring",
}

def _norm_key(k: str) -> str:
    k = re.sub(r"[\s\-]+", "_", (k or "").strip().lower())
    return _FIELD_ALIASES.get(k, k if k in _ASSET_FIELDS else k)

def _as_bool(v: Any) -> Optional[bool]:
    if v is None or v == "":
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ("1", "true", "yes", "y", "on", "enabled", "secure"):
        return True
    if s in ("0", "false", "no", "n", "off", "disabled", "none", "insecure"):
        return False
    return None

def _as_list(v: Any) -> List[str]:
    if v is None or v == "":
        return []
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in re.split(r"[,|;/]+", str(v)) if x.strip()]

def _normalize_asset(raw: Dict[str, Any], idx: int) -> Dict[str, Any]:
    a: Dict[str, Any] = {f: "" for f in _ASSET_FIELDS}
    a["id"] = str(raw.get("id") or raw.get("name") or f"asset-{idx+1}")
    for k, v in raw.items():
        nk = _norm_key(str(k))
        if nk in a:
            a[nk] = v if not isinstance(v, (list, dict)) else v
    a["protocols"] = _as_list(a.get("protocols"))
    a["ports"] = _as_list(a.get("ports"))
    # Normalize ports to "tcp/N" form where possible
    norm_ports = []
    for p in a["ports"]:
        pl = parse_port_list(str(p))
        if pl:
            for x in pl:
                norm_ports.append(f"{x['proto']}/{x['port']}")
        else:
            norm_ports.append(str(p))
    a["ports"] = norm_ports
    a["name"] = str(a.get("name") or a["id"])
    a["vendor"] = str(a.get("vendor") or "").strip()
    a["model"] = str(a.get("model") or "").strip()
    a["firmware"] = str(a.get("firmware") or "").strip()
    a["os"] = str(a.get("os") or "").strip()
    a["zone"] = str(a.get("zone") or "").strip()
    a["role"] = str(a.get("role") or "").strip()
    a["exposure"] = str(a.get("exposure") or "").strip().lower()
    a["ip"] = str(a.get("ip") or "").strip()
    a["auth"] = _as_bool(a.get("auth"))
    a["encrypt"] = _as_bool(a.get("encrypt"))
    a["remote_access"] = _as_bool(a.get("remote_access")) if a.get("remote_access") != "" else None
    a["backup"] = _as_bool(a.get("backup")) if a.get("backup") != "" else None
    a["monitoring"] = _as_bool(a.get("monitoring")) if a.get("monitoring") != "" else None
    a["criticality"] = str(a.get("criticality") or "").strip().lower()
    # Purdue
    try:
        a["purdue"] = float(a["purdue"]) if a.get("purdue") not in ("", None) else None
    except (TypeError, ValueError):
        a["purdue"] = None
    # Infer protocols from ports
    if not a["protocols"] and a["ports"]:
        inferred = []
        for p in a["ports"]:
            m = re.match(r"(?i)(tcp|udp)/(\d+)", p)
            if m:
                for hit in identify_by_port(m.group(1), int(m.group(2))):
                    if hit["key"] not in inferred:
                        inferred.append(hit["key"])
        a["protocols"] = inferred
    # Resolve protocol aliases to keys
    resolved = []
    for p in a["protocols"]:
        key = identify_by_name(p) or p.lower().strip()
        resolved.append(key)
    a["protocols"] = resolved
    return a

def parse_inventory_json(text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    warnings: List[str] = []
    try:
        data = json.loads(text)
    except ValueError as e:
        return [], [f"JSON parse error: {e}"]
    rows: List[Any]
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        for k in ("assets", "devices", "inventory", "hosts", "items"):
            if isinstance(data.get(k), list):
                rows = data[k]
                break
        else:
            rows = [data]
    else:
        return [], ["JSON root must be object or array"]
    assets = []
    for i, r in enumerate(rows):
        if not isinstance(r, dict):
            warnings.append(f"Row {i+1}: skipped non-object")
            continue
        try:
            assets.append(_normalize_asset(r, i))
        except Exception as e:
            warnings.append(f"Row {i+1}: {e}")
    return assets, warnings

def parse_inventory_csv(text: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    warnings: List[str] = []
    # Sniff dialect tolerantly
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    try:
        reader = csv.DictReader(io.StringIO(text), dialect=dialect)
        rows = list(reader)
    except csv.Error as e:
        return [], [f"CSV parse error: {e}"]
    if not rows:
        # Maybe no header — try plain rows
        return [], ["CSV appears empty or header-only"]
    assets = []
    for i, r in enumerate(rows):
        try:
            # Drop None keys from ragged rows
            clean = {str(k): v for k, v in r.items() if k is not None}
            assets.append(_normalize_asset(clean, i))
        except Exception as e:
            warnings.append(f"Row {i+1}: {e}")
    return assets, warnings

def load_inventory(path: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    p = Path(path).expanduser()
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return [], [f"Cannot read {p}: {e}"]
    if not text.strip():
        return [], ["File is empty"]
    # Decide by suffix / content
    suf = p.suffix.lower()
    if suf in (".json", ".jsn"):
        return parse_inventory_json(text)
    if suf in (".csv", ".tsv", ".txt"):
        assets, w = parse_inventory_csv(text)
        if assets:
            return assets, w
        # fall through to JSON attempt
    # Autodetect
    if text.lstrip().startswith(("{", "[")):
        return parse_inventory_json(text)
    return parse_inventory_csv(text)
