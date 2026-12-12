from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from .identity_constants import __version__
from .config import CONFIG
from .default_creds import DEFAULT_CREDS, LEGACY_OS_PATTERNS, VENDOR_ALIASES
from .finding_model import finding
from .protocol_kb import PROTOCOLS
from .scoring import compute_grade
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT RULES
# ═══════════════════════════════════════════════════════════════


def _vendor_key(name: str) -> Optional[str]:
    n = (name or "").strip().lower()
    if not n:
        return None
    for key, aliases in VENDOR_ALIASES.items():
        for a in aliases:
            if a in n or n in a:
                return key
    return n.split()[0] if n else None

def _is_public_ip(ip: str) -> Optional[bool]:
    try:
        addr = ipaddress.ip_address(ip.split("/")[0].strip())
        return not (addr.is_private or addr.is_loopback or addr.is_link_local
                    or addr.is_reserved or addr.is_multicast)
    except ValueError:
        return None

def _zone_kind(zone: str) -> str:
    z = (zone or "").lower()
    ot_kw = [k.strip() for k in str(CONFIG.get("ot_zone_keywords", "")).split(",") if k.strip()]
    it_kw = [k.strip() for k in str(CONFIG.get("it_zone_keywords", "")).split(",") if k.strip()]
    for k in ot_kw:
        if k and k in z:
            return "ot"
    for k in it_kw:
        if k and k in z:
            return "it"
    if z.strip() in ("", "unknown", "n/a", "na"):
        return "unknown"
    return "other"

def _parse_year(text: str) -> Optional[int]:
    if not text:
        return None
    m = re.search(r"(20\d{2}|19\d{2})", str(text))
    if m:
        return int(m.group(1))
    return None

def audit_asset(asset: Dict[str, Any]) -> List[Dict[str, str]]:
    """Run all offline checks against one normalized asset."""
    findings: List[Dict[str, str]] = []
    name = asset.get("name") or asset.get("id") or "?"
    vendor = asset.get("vendor") or ""
    vkey = _vendor_key(vendor)

    # 1) Protocol exposure / auth / encrypt
    for proto_key in asset.get("protocols") or []:
        meta = PROTOCOLS.get(proto_key)
        if not meta:
            # Unknown protocol name — info only
            findings.append(finding(
                "protocol", "unknown-protocol", "info",
                f"Unrecognized protocol '{proto_key}'",
                detail=f"Asset {name} lists protocol '{proto_key}' not in OICS KB.",
                remediation="Confirm spelling or add to local notes.",
                asset=name, evidence=proto_key,
            ))
            continue
        # Unauthenticated industrial protocol
        auth = meta.get("auth")
        if auth is False or auth == 0:
            sev = "high"
            if asset.get("exposure") in ("internet", "public", "wan", "external"):
                sev = "critical"
            findings.append(finding(
                "protocol", "unauth-protocol", sev,
                f"{meta['name']} has no built-in authentication",
                detail=(f"{name} speaks {meta['name']} which provides no native auth. "
                        f"Write-capable={meta.get('write_capable')}. {meta.get('notes','')}"),
                remediation=("Place behind an OT firewall / data diode; require VPN or "
                             "application gateway; enable vendor security extensions "
                             "(Modbus Security, CIP Security, SAv5, OPC UA SignAndEncrypt, "
                             "BACnet/SC, IEC 62351) where available."),
                attack_ics="TA0107,T0855,T0869",
                nist="5.1,6.2.1,AP.9",
                iec62443="SR 1.1,SR 1.2,SR 5.1,SR 5.2",
                asset=name, evidence=proto_key,
            ))
        elif isinstance(auth, str) and "optional" in auth.lower():
            if asset.get("auth") is False or asset.get("auth") is None:
                findings.append(finding(
                    "protocol", "optional-auth-disabled", "high",
                    f"{meta['name']} authentication appears disabled",
                    detail=f"{name}: {meta['name']} supports auth ({auth}) but asset.auth is not enabled.",
                    remediation=f"Enable {auth} and enforce it on all peers.",
                    attack_ics="TA0107,T0855,T0859",
                    nist="6.2.1,AP.4",
                    iec62443="SR 1.1,SR 1.2",
                    asset=name, evidence=proto_key,
                ))
        # No encryption
        enc = meta.get("encrypt")
        if enc is False or enc == 0:
            findings.append(finding(
                "protocol", "no-encryption", "medium",
                f"{meta['name']} provides no confidentiality",
                detail=f"Traffic to {name} via {meta['name']} is plaintext — MITM / replay risk.",
                remediation="Tunnel via IPsec/TLS gateway; enable protocol-level crypto if offered.",
                attack_ics="TA0105,T0842,T0830",
                nist="6.4,AP.11",
                iec62443="SR 4.1,SR 4.3,SR 3.1",
                asset=name, evidence=proto_key,
            ))
        elif isinstance(enc, str) and "optional" in enc.lower():
            if asset.get("encrypt") is False or asset.get("encrypt") is None:
                findings.append(finding(
                    "protocol", "optional-crypto-disabled", "medium",
                    f"{meta['name']} encryption not enabled",
                    detail=f"{name}: encryption is optional ({enc}) and not marked enabled.",
                    remediation="Enforce SignAndEncrypt / TLS / SAv5 MAC as applicable.",
                    attack_ics="TA0105,T0830",
                    nist="6.4",
                    iec62443="SR 4.1,SR 4.3",
                    asset=name, evidence=proto_key,
                ))
        # Low security level + write capable
        if meta.get("write_capable") and int(meta.get("security_level", 0) or 0) <= 1:
            if asset.get("role", "").lower() in ("plc", "rtu", "ied", "controller", "dcs", "pac"):
                findings.append(finding(
                    "protocol", "write-on-controller", "high",
                    f"Write-capable low-security protocol on controller",
                    detail=(f"{name} ({asset.get('role')}) exposes {meta['name']} "
                            f"(SL={meta.get('security_level')})."),
                    remediation="Restrict engineering/write functions to jump hosts; "
                                "monitor function codes; enforce allow-lists.",
                    attack_ics="TA0107,T0855,T0836,T0821",
                    nist="5.1,6.2.2,AP.9",
                    iec62443="SR 2.1,SR 5.1,SR 5.2",
                    asset=name, evidence=proto_key,
                ))

    # 2) Exposure: ICS protocol on internet / IT
    exposure = (asset.get("exposure") or "").lower()
    pub = _is_public_ip(asset.get("ip") or "")
    if exposure in ("internet", "public", "wan", "external") or pub is True:
        if asset.get("protocols"):
            findings.append(finding(
                "exposure", "internet-facing-ot", "critical",
                "OT asset appears Internet-reachable",
                detail=(f"{name} ip={asset.get('ip')} exposure={exposure or 'public-ip'} "
                        f"protocols={','.join(asset.get('protocols') or [])}"),
                remediation="Remove public exposure; place behind OT DMZ + allow-listed VPN; "
                            "register in attack-surface inventory.",
                attack_ics="TA0001,T0883,T0819,T0822",
                nist="5.1,5.2,5.3,AP.9",
                iec62443="SR 1.13,SR 5.1,SR 5.2",
                asset=name, evidence=asset.get("ip") or exposure,
            ))
        else:
            findings.append(finding(
                "exposure", "internet-facing-host", "high",
                "Host marked Internet-reachable",
                detail=f"{name} exposure={exposure or 'public-ip'}",
                remediation="Confirm necessity; enforce MFA VPN; minimize open ports.",
                attack_ics="TA0001,T0883",
                nist="5.2,AP.9",
                iec62443="SR 1.13,SR 5.2",
                asset=name, evidence=asset.get("ip") or exposure,
            ))

    # 3) Flat network / IT-OT mixing
    zk = _zone_kind(asset.get("zone") or "")
    purdue = asset.get("purdue")
    if zk == "it" and asset.get("protocols"):
        ics_protos = [p for p in asset["protocols"] if p in PROTOCOLS]
        if ics_protos:
            findings.append(finding(
                "segmentation", "ics-on-it-zone", "critical",
                "ICS protocol present on an IT-labelled zone",
                detail=f"{name} zone='{asset.get('zone')}' protocols={ics_protos}",
                remediation="Move to OT zone / Purdue L1-L2; enforce conduits per IEC 62443.",
                attack_ics="TA0101,T0866,T0886",
                nist="5.1,5.3",
                iec62443="SR 5.1,SR 5.2,SR 5.4",
                asset=name, evidence=asset.get("zone") or "",
            ))
    if zk == "unknown" and asset.get("protocols"):
        findings.append(finding(
            "segmentation", "unlabelled-zone", "medium",
            "OT asset has no zone / segment label",
            detail=f"{name} has protocols but zone is empty/unknown — cannot verify segmentation.",
            remediation="Tag every asset with Purdue level and zone; maintain CMDB.",
            attack_ics="TA0102",
            nist="AP.1,5.1",
            iec62443="SR 7.8,SR 5.1",
            asset=name, evidence="zone empty",
        ))
    if purdue is not None:
        try:
            pl = float(purdue)
            if pl >= 4 and asset.get("protocols"):
                findings.append(finding(
                    "segmentation", "ics-above-l3", "high",
                    f"ICS protocol at Purdue Level {pl}",
                    detail=f"{name} at L{pl} still speaks {asset.get('protocols')}",
                    remediation="Terminate ICS protocols at L3.5 DMZ; use brokers / historians.",
                    attack_ics="TA0101,T0866",
                    nist="5.1,5.3",
                    iec62443="SR 5.1,SR 5.4",
                    asset=name, evidence=f"purdue={pl}",
                ))
        except (TypeError, ValueError):
            pass

    # 4) Default credentials (vendor match)
    if vkey:
        for dc in DEFAULT_CREDS:
            if dc["vendor"] == vkey or dc["vendor"] in (vendor or "").lower():
                findings.append(finding(
                    "credentials", "default-creds-risk", "high",
                    f"Vendor '{vendor or vkey}' has known default credentials",
                    detail=(f"{name}: reference default {dc['user']}/{dc['password']} "
                            f"for {dc['product']} — {dc['note']}. "
                            f"(Offline check: verify on asset that defaults were changed.)"),
                    remediation="Force unique credentials; disable default accounts; "
                                "vault secrets; MFA on engineering access.",
                    attack_ics="TA0001,T0812,T0859",
                    nist="6.2.1,AP.4,AP.13",
                    iec62443="SR 1.1,SR 1.3,SR 1.5,SR 1.7",
                    asset=name, evidence=f"{dc['vendor']}:{dc['product']}",
                ))
                break  # one finding per asset is enough

    # 5) Outdated firmware
    fw = asset.get("firmware") or ""
    patch = asset.get("last_patch") or ""
    year = _parse_year(patch) or _parse_year(fw)
    max_age = int(CONFIG.get("firmware_max_age", 5) or 5)
    current_year = datetime.now().year
    if year and (current_year - year) >= max_age:
        sev = "high" if (current_year - year) >= max_age + 2 else "medium"
        findings.append(finding(
            "firmware", "outdated-firmware", sev,
            f"Firmware / patch age ≥ {max_age} years",
            detail=f"{name} firmware='{fw}' last_patch='{patch}' inferred_year={year}",
            remediation="Establish OT patch cadence; test in lab; track vendor advisories "
                        "(CISA ICS-CERT / vendor PSIRT).",
            attack_ics="TA0110,T0857,T0839",
            nist="AP.3,6.3",
            iec62443="SR 3.4,SR 7.6",
            asset=name, evidence=f"year={year}",
        ))
    elif not fw and asset.get("role", "").lower() in ("plc", "rtu", "ied", "controller", "hmi"):
        findings.append(finding(
            "firmware", "missing-firmware-info", "low",
            "Firmware version not recorded",
            detail=f"{name} has no firmware field — inventory gap.",
            remediation="Collect firmware versions during walkdown / passive discovery.",
            attack_ics="TA0102",
            nist="AP.1,AP.2",
            iec62443="SR 7.8",
            asset=name, evidence="",
        ))

    # 6) Legacy OS on HMI / engineering / server
    os_str = asset.get("os") or ""
    if os_str:
        for pat, sev in LEGACY_OS_PATTERNS:
            if re.search(pat, os_str, re.I):
                findings.append(finding(
                    "os", "legacy-os", sev,
                    f"Legacy / unsupported OS: {os_str}",
                    detail=f"{name} role={asset.get('role')} runs '{os_str}'",
                    remediation="Isolate; virtualize with compensating controls; plan migration; "
                                "remove Internet paths; application whitelisting.",
                    attack_ics="TA0100,T0814,T0826",
                    nist="AP.3,AP.5,6.3",
                    iec62443="SR 3.2,SR 7.7",
                    asset=name, evidence=os_str,
                ))
                break

    # 7) Remote access without monitoring / backup flags
    if asset.get("remote_access") is True:
        findings.append(finding(
            "remote", "remote-access-enabled", "medium",
            "Remote access flagged on OT asset",
            detail=f"{name} remote_access=true — ensure jump-host / MFA / recording.",
            remediation="Broker all remote sessions via PAM / jump host; MFA; session recording.",
            attack_ics="TA0001,T0822,T0886",
            nist="5.2,6.2.1",
            iec62443="SR 1.13,SR 2.1",
            asset=name, evidence="remote_access=true",
        ))
    if asset.get("monitoring") is False:
        findings.append(finding(
            "visibility", "no-monitoring", "medium",
            "Asset explicitly not monitored",
            detail=f"{name} monitoring=false",
            remediation="Forward OT logs / NetFlow to OT SIEM; deploy anomaly detection.",
            attack_ics="TA0103",
            nist="AP.6,6.6",
            iec62443="SR 6.2,SR 2.8",
            asset=name, evidence="monitoring=false",
        ))
    if asset.get("backup") is False and asset.get("role", "").lower() in (
            "plc", "rtu", "controller", "hmi", "historian", "eng"):
        findings.append(finding(
            "resilience", "no-backup", "high",
            "Critical OT asset has no backup flag",
            detail=f"{name} role={asset.get('role')} backup=false",
            remediation="Version-control PLC projects; immutable backups; test restore.",
            attack_ics="TA0106,T0809",
            nist="AP.10,6.7",
            iec62443="SR 7.3,SR 7.4",
            asset=name, evidence="backup=false",
        ))

    # 8) Engineering ports commonly dangerous
    dangerous = {102, 502, 1911, 1217, 11740, 2222, 44818, 20000, 2404, 789, 1962}
    for p in asset.get("ports") or []:
        m = re.search(r"(\d+)", str(p))
        if not m:
            continue
        pn = int(m.group(1))
        if pn in dangerous and exposure in ("internet", "public", "wan", "external"):
            findings.append(finding(
                "exposure", "eng-port-public", "critical",
                f"Engineering / ICS port {pn} on public exposure",
                detail=f"{name} has port {p} with exposure={exposure}",
                remediation="Block at perimeter; allow-list; monitor.",
                attack_ics="TA0001,T0883,T0885",
                nist="AP.9,5.2",
                iec62443="SR 5.2,SR 7.7",
                asset=name, evidence=str(p),
            ))

    # Pass marker when clean
    if not findings:
        findings.append(finding(
            "general", "clean", "pass",
            f"No rule hits for {name}",
            detail="Asset passed all currently enabled offline checks.",
            asset=name,
        ))
    return findings

def audit_inventory(assets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Full inventory audit → report dict."""
    all_findings: List[Dict[str, str]] = []
    per_asset: Dict[str, List[Dict[str, str]]] = {}
    for i, a in enumerate(assets):
        ff = audit_asset(a)
        per_asset[a.get("id") or a.get("name") or str(i)] = ff
        all_findings.extend(ff)

    # Fleet-level: flat network detection
    zones = {}
    for a in assets:
        z = (a.get("zone") or "unknown").strip() or "unknown"
        zones.setdefault(z, []).append(a)
    if len(zones) <= 1 and len(assets) >= 3:
        all_findings.append(finding(
            "segmentation", "flat-network", "high",
            "Inventory appears flat (≤1 zone for ≥3 assets)",
            detail=f"Zones observed: {list(zones.keys())}",
            remediation="Design Purdue / IEC 62443 zones & conduits; segment IT/OT.",
            attack_ics="TA0101",
            nist="5.1",
            iec62443="SR 5.1",
            asset="FLEET", evidence=str(list(zones.keys())),
        ))
    # IT and OT assets sharing implied L3
    it_assets = [a for a in assets if _zone_kind(a.get("zone") or "") == "it"]
    ot_assets = [a for a in assets
                 if _zone_kind(a.get("zone") or "") != "it"
                 and ( _zone_kind(a.get("zone") or "") == "ot" or a.get("protocols"))]
    if it_assets and ot_assets:
        # Check overlapping /24
        def _net24(ip: str) -> Optional[str]:
            try:
                a = ipaddress.ip_address(ip.split("/")[0])
                if isinstance(a, ipaddress.IPv4Address):
                    return str(ipaddress.ip_network(f"{a}/24", strict=False))
            except ValueError:
                return None
            return None
        it_nets = {_net24(a.get("ip") or "") for a in it_assets}
        ot_nets = {_net24(a.get("ip") or "") for a in ot_assets}
        it_nets.discard(None); ot_nets.discard(None)
        overlap = it_nets & ot_nets
        if overlap:
            all_findings.append(finding(
                "segmentation", "it-ot-same-subnet", "critical",
                "IT and OT assets share /24 subnet(s)",
                detail=f"Overlapping subnets: {sorted(overlap)}",
                remediation="Re-IP OT onto dedicated ranges; firewall conduits.",
                attack_ics="TA0101,T0866",
                nist="5.1,5.3",
                iec62443="SR 5.1,SR 5.2",
                asset="FLEET", evidence=",".join(sorted(overlap)),
            ))

    grade = compute_grade(all_findings, assets)
    return {
        "tool": "OICS",
        "version": __version__,
        "timestamp": stamp(),
        "asset_count": len(assets),
        "assets": assets,
        "findings": all_findings,
        "per_asset": per_asset,
        "grade": grade,
        "offline": True,
        "read_only": True,
    }
