from __future__ import annotations

from typing import Any, Dict, List

from .audit_rules import audit_inventory
from .inventory_parsers import _normalize_asset

# ═══════════════════════════════════════════════════════════════
# DEMO INVENTORY GENERATOR
# ═══════════════════════════════════════════════════════════════


def generate_demo_inventory() -> List[Dict[str, Any]]:
    """Realistic insecure plant inventory for --demo / self-test."""
    return [
        {
            "id": "PLC-BLOWER-01", "name": "Blower PLC", "ip": "10.50.1.10",
            "vendor": "Siemens", "model": "S7-315-2DP", "firmware": "3.2.1 (2012)",
            "os": "", "role": "plc", "zone": "plant-ot-cell-a", "purdue": 1,
            "protocols": "s7comm", "ports": "tcp/102", "exposure": "internal",
            "auth": False, "encrypt": False, "last_patch": "2012-06",
            "criticality": "high", "backup": False, "monitoring": False,
        },
        {
            "id": "PLC-PACK-02", "name": "Packaging Line PLC", "ip": "10.50.1.11",
            "vendor": "Rockwell", "model": "CompactLogix 5370", "firmware": "20.11",
            "role": "plc", "zone": "plant-ot-cell-a", "purdue": 1,
            "protocols": "enip-cip", "ports": "tcp/44818,udp/2222",
            "exposure": "internal", "auth": False, "encrypt": False,
            "last_patch": "2016-01", "criticality": "high", "backup": True,
            "monitoring": False,
        },
        {
            "id": "RTU-SUB-01", "name": "Substation RTU", "ip": "10.60.2.5",
            "vendor": "GE", "model": "Multilin C60", "firmware": "7.0 (2014)",
            "role": "rtu", "zone": "substation-ot", "purdue": 1,
            "protocols": "dnp3,iec104", "ports": "tcp/20000,tcp/2404",
            "exposure": "internal", "auth": False, "encrypt": False,
            "last_patch": "2014-09", "criticality": "critical", "backup": False,
            "monitoring": True,
        },
        {
            "id": "HMI-LINE-A", "name": "Line A HMI", "ip": "10.50.2.20",
            "vendor": "Siemens", "model": "Comfort Panel TP1200", "firmware": "13.0",
            "os": "Windows CE 6.0", "role": "hmi", "zone": "plant-ot-cell-a",
            "purdue": 2, "protocols": "s7comm,opc-da", "ports": "tcp/102,tcp/135",
            "exposure": "internal", "auth": True, "encrypt": False,
            "last_patch": "2015-03", "criticality": "high", "backup": False,
            "monitoring": False, "remote_access": True,
        },
        {
            "id": "ENG-WS-01", "name": "Engineering Workstation", "ip": "10.50.2.50",
            "vendor": "Dell", "model": "OptiPlex", "firmware": "",
            "os": "Windows 7 SP1", "role": "eng", "zone": "plant-ot-cell-a",
            "purdue": 2, "protocols": "s7comm,enip-cip,codesys",
            "ports": "tcp/102,tcp/44818,tcp/1217", "exposure": "internal",
            "auth": True, "encrypt": False, "last_patch": "2018-11",
            "criticality": "high", "backup": False, "monitoring": False,
            "remote_access": True,
        },
        {
            "id": "BMS-JACE-01", "name": "Building JACE", "ip": "192.168.10.8",
            "vendor": "Tridium", "model": "JACE-8000", "firmware": "4.8",
            "role": "controller", "zone": "building-bms", "purdue": 1,
            "protocols": "niagara-fox,bacnet", "ports": "tcp/1911,udp/47808",
            "exposure": "internal", "auth": False, "encrypt": False,
            "last_patch": "2017-04", "criticality": "medium", "backup": False,
            "monitoring": False,
        },
        {
            "id": "OPC-UA-GW", "name": "OPC UA Gateway", "ip": "10.50.3.5",
            "vendor": "Softing", "model": "dataFEED", "firmware": "1.42",
            "role": "gateway", "zone": "ot-dmz", "purdue": 3.5,
            "protocols": "opcua", "ports": "tcp/4840",
            "exposure": "internal", "auth": False, "encrypt": False,
            "last_patch": "2019-01", "criticality": "high", "backup": True,
            "monitoring": True, "notes": "SecurityPolicy#None still enabled",
        },
        {
            "id": "HIST-01", "name": "Plant Historian", "ip": "10.40.1.10",
            "vendor": "AVEVA", "model": "PI Server", "firmware": "2018",
            "os": "Windows Server 2012 R2", "role": "historian",
            "zone": "ot-dmz", "purdue": 3.5, "protocols": "opcua,mqtt-sparkplug",
            "ports": "tcp/4840,tcp/1883", "exposure": "internal",
            "auth": True, "encrypt": False, "last_patch": "2018-06",
            "criticality": "high", "backup": True, "monitoring": True,
        },
        {
            "id": "PLC-PUBLIC", "name": "Demo PLC (MISCONFIGURED)", "ip": "203.0.113.50",
            "vendor": "Unitronics", "model": "Vision570", "firmware": "1.0",
            "role": "plc", "zone": "corp-it", "purdue": 4,
            "protocols": "modbus-tcp", "ports": "tcp/502",
            "exposure": "internet", "auth": False, "encrypt": False,
            "last_patch": "2011-01", "criticality": "high", "backup": False,
            "monitoring": False, "remote_access": True,
            "notes": "Intentionally bad — public Modbus for demo",
        },
        {
            "id": "SW-OT-01", "name": "OT Access Switch", "ip": "10.50.0.2",
            "vendor": "Moxa", "model": "EDS-508A", "firmware": "3.1",
            "role": "switch", "zone": "plant-ot-cell-a", "purdue": 1,
            "protocols": "", "ports": "tcp/80,tcp/23,udp/161",
            "exposure": "internal", "auth": False, "encrypt": False,
            "last_patch": "2013-05", "criticality": "medium", "backup": False,
            "monitoring": False,
        },
        {
            "id": "IT-FILE-01", "name": "Corp File Server", "ip": "10.50.1.100",
            "vendor": "Microsoft", "model": "Windows Server", "firmware": "",
            "os": "Windows Server 2016", "role": "server", "zone": "corp-it",
            "purdue": 4, "protocols": "", "ports": "tcp/445,tcp/3389",
            "exposure": "internal", "auth": True, "encrypt": True,
            "last_patch": "2024-01", "criticality": "medium", "backup": True,
            "monitoring": True,
            "notes": "Same /24 as blower PLC — flat IT/OT example",
        },
        {
            "id": "VFD-01", "name": "Conveyor VFD", "ip": "10.50.1.30",
            "vendor": "Schneider", "model": "Altivar 320", "firmware": "1.5",
            "role": "drive", "zone": "plant-ot-cell-a", "purdue": 0,
            "protocols": "modbus-tcp", "ports": "tcp/502",
            "exposure": "internal", "auth": False, "encrypt": False,
            "last_patch": "2015-08", "criticality": "medium", "backup": False,
            "monitoring": False,
        },
    ]

def demo_report() -> Dict[str, Any]:
    assets = generate_demo_inventory()
    # Re-normalize through the same path as file loads
    normalized = [_normalize_asset(a, i) for i, a in enumerate(assets)]
    return audit_inventory(normalized)
