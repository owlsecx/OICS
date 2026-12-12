from __future__ import annotations

import os
import sys
import time
import traceback

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_attack, module_audit_inventory, module_creds, module_decode, module_demo, module_function_codes, module_identify_name, module_identify_ports, module_kb, module_last_report, module_purdue, module_settings
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Inventory",     "CSV/JSON OT asset risk audit"),
    ("2",  C.GREEN,   "Run Demo",            "generate insecure plant & audit"),
    ("3",  C.CYAN,    "Identify Ports",      "map ports → ICS protocols"),
    ("4",  C.CYAN,    "Protocol Lookup",     "KB search by name / alias / port"),
    ("5",  C.CYAN,    "Decode Packet Hex",   "Modbus/DNP3/S7/ENIP/BACnet/…"),
    ("6",  C.MAGENTA, "Protocol KB Browse",  "ports, auth, CVE classes"),
    ("7",  C.MAGENTA, "Function Codes",      "Modbus / DNP3 / CIP / S7 / 104"),
    ("8",  C.MAGENTA, "ATT&CK / 62443 / NIST","framework reference"),
    ("9",  C.BLUE,    "Default Creds Ref",   "offline vendor default list"),
    ("10", C.BLUE,    "Purdue Model",        "zone & level reference"),
    ("11", C.BLUE,    "Last Report",         "re-display / re-export"),
    ("S",  C.YELLOW,  "Settings",            "save dir, thresholds, …"),
    ("A",  C.YELLOW,  "About",               "version & scope"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_audit_inventory,
    "2":  module_demo,
    "3":  module_identify_ports,
    "4":  module_identify_name,
    "5":  module_decode,
    "6":  module_kb,
    "7":  module_function_codes,
    "8":  module_attack,
    "9":  module_creds,
    "10": module_purdue,
    "11": module_last_report,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}"
                  f"{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n\n  [✔] Goodbye! — {__website__}\n", C.GREEN)); return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:
                err(f"Module error: {e}")
                if os.environ.get("OICS_DEBUG"):
                    traceback.print_exc()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
