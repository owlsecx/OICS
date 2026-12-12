from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════


_APP_DIR      = Path.home() / "OICS"
_CONFIG_FILE  = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "save_dir":          str(_APP_DIR),
    "clipboard":         True,
    "min_severity":      "info",
    "firmware_max_age":  5,          # years before firmware counts as outdated
    "show_pass":         False,
    "internal_nets":     "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10",
    "ot_zone_keywords":  "ot,ics,scada,plant,process,control,cell,level0,level1,level2,dmz-ot,field",
    "it_zone_keywords":  "it,corp,corporate,office,enterprise,business,guest,level4,level5",
    "max_hex_bytes":     65536,
    "default_format":    "txt",
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
