from __future__ import annotations

import sys
import time

from . import ansi as ui
from . import __website__
from .ansi import C, clear, color, pause, terminal_width
from .modules import _audit_module, module_about, module_audit_root, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings
from .ui import banner, err, warn

_MENU_ITEMS = [("1",  C.GREEN,   "Audit Cassandra",      "cassandra.yaml + cassandra-env.sh (JMX)"),
    ("2",  C.GREEN,   "Audit ScyllaDB",       "scylla.yaml + Alternator / REST API"), ("3",  C.GREEN,   "Audit CouchDB",        "local.ini / etc dir + vm.args"),
    ("4",  C.GREEN,   "Audit Memcached",      "memcached.conf / sysconfig / unit"), ("5",  C.GREEN,   "Audit cqlshrc",        "client credentials file"),
    ("6",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"), ("7",  C.GREEN,   "Scan This Host",       "find configs locally (read-only)"),
    ("8",  C.CYAN,    "Explain Rule",         "CWE / CVE / ATT&CK + remediation"), ("T",  C.MAGENTA, "Hardened Templates",   "secure baselines for all four stores"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"), ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened configs"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."), ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]


_DISPATCH = {"1": _audit_module("cassandra"), "2": _audit_module("scylla"), "3": _audit_module("couchdb"), "4": _audit_module("memcached"),
    "5": _audit_module("cqlshrc"), "6": module_audit_root, "7": module_scan_local, "8": module_explain, "T": module_hardening_template,
    "R": module_rules, "D": module_demo, "S": module_settings, "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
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
                return
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
