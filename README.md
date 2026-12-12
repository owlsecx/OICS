<h1 align="center">🦉 OICS</h1>

<p align="center"><b>ICS / SCADA / OT Offline Security Auditor</b><br/>
protocol intelligence · packet decode · inventory audit · ATT&CK-ICS · NIST 800-82 · IEC 62443 · Purdue zones</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OICS/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — OICS never touches a live device and never sends a packet. Audit only environments you are permitted to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OICS is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OICS is an offline toolkit for industrial-control-systems security. It carries a
protocol knowledge base (Modbus/TCP, DNP3, S7comm/S7commPlus, EtherNet/IP+CIP,
BACnet/IP, OPC UA, IEC 60870-5-104, PROFINET, IEC 61850 MMS/GOOSE, HART-IP,
Niagara Fox, CODESYS, GE-SRTP, OMRON FINS, MELSEC, Crimson, …), identifies
protocols from port lists / banners / pasted packet hex, and decodes packets
down to their fields — all by pure parsing. It audits an OT asset inventory
(CSV/JSON) for exposure, unauthenticated protocols, default creds, outdated
firmware, flat IT/OT networks, legacy HMI OS, remote access and missing
monitoring, maps findings to MITRE ATT&CK for ICS, NIST SP 800-82r3 and
IEC 62443-3-3, lays out a Purdue/ISA-95 zone and conduit model, grades the risk
A+…F and exports TXT / Markdown / JSON / CSV / SARIF 2.1.0.

---

## 💭 Why I built this

You usually can't scan an OT network — an active probe can trip a safety system.
So the useful work is offline: read the inventory, read the captures, know the
protocols cold, and reason about exposure against the real frameworks. I wanted
one read-only tool that decodes the weird industrial packets, understands what
each protocol exposes, and turns an asset list into an ATT&CK-ICS / IEC 62443
report with a grade — without ever putting a byte on the wire.

---

## ✨ Features

- **Protocol knowledge base** — ports, security properties, typical CVE classes
  for the major ICS/OT protocols
- **Offline identification** from port lists, banner text or pasted packet hex
- **Deep packet decoders** — Modbus MBAP+PDU, DNP3 link/transport/app,
  TPKT/COTP/S7, ENIP+CIP, BVLC/NPDU/APDU, OPC UA, IEC-104 APCI/ASDU, PN-DCP;
  function-code dictionaries flag write / control operations
- **OT inventory auditor** (CSV/JSON, tolerant) — exposure, unauth protocols,
  default creds, outdated firmware, flat networks, legacy HMI OS, remote access
- **Framework mapping** — MITRE ATT&CK for ICS, NIST SP 800-82r3, IEC 62443-3-3
- **Purdue / ISA-95** zone map and conduit analysis
- **Weighted A+…F risk grade** with a remediation plan
- **Exports** — TXT / Markdown / JSON / CSV / **SARIF 2.1.0**, `--fail-on` CI gate
- **Self-test** (`--demo`) with a generated insecure plant
- Interactive menu-driven TUI and a full non-interactive CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OICS` from the
[v1.0 release](https://github.com/owlsecx/OICS/releases/tag/v1.0):

```bash
chmod +x OICS
./OICS --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OICS.git
cd OICS
python3 -m oics --help        # run in place
pip install .                  # or install the `OICS` command
```

---

## 🚀 Usage

```bash
OICS                                             # interactive menu
OICS --demo                                      # generate & audit a sample plant
OICS --path inventory.csv --format sarif -o out.sarif
OICS --path assets.json --fail-on high           # CI gate
OICS --protocol-identify 502,20000,102,44818     # identify from ports
OICS --lookup modbus                             # protocol lookup
OICS --decode-hex 000100000006ff0300000001       # decode a Modbus packet
OICS --list-protocols | --list-rules | --list-creds | --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`oics/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OICS.desktop
oics/
oics/__init__.py
oics/__main__.py
oics/attack_ics.py
oics/audit_rules.py
oics/banner.py
oics/cli_non_interactive_mode.py
oics/colour_design_system.py
oics/config.py
oics/default_creds.py
oics/demo_generator.py
oics/entry_point.py
oics/finding_model.py
oics/identity_constants.py
oics/interactive_modules.py
oics/inventory_parsers.py
oics/main_menu.py
oics/packet_decoders.py
oics/parsers_hex.py
oics/protocol_kb.py
oics/report_renderers.py
oics/scoring.py
oics/ui_primitives.py
```

---

## 🔍 Transparency

OICS is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OICS/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OICS is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
