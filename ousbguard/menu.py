

from __future__ import annotations
from .interactive import module_compare
from .deps import sys, time
from .constants import __website__
from .interactive import module_about, module_audit_daemon, module_audit_root, module_audit_rules, module_category_view, module_demo, module_explain, module_hardening_template, module_rule_tester, module_rules, module_scan_local, module_settings
from . import ui
from .ui import C, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit This Host",      "USBGuard + kernel + udev (read-only)"),
    ("2",  C.GREEN,   "Audit Offline Root",   "mounted image / extracted tree"),
    ("3",  C.GREEN,   "Audit rules.conf",     "rule file or rules.d directory"),
    ("4",  C.GREEN,   "Audit Daemon Config",  "usbguard-daemon.conf + IPC"),
    ("5",  C.CYAN,    "Rule Tester",          "paste rules, see parse + risks"),
    ("6",  C.CYAN,    "Category View",        "re-show last findings by category"),
    ("7",  C.MAGENTA, "Hardened Templates",   "daemon / rules / modprobe / IPC / rewrite"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened host"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",             "filters, masking, checks ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": module_scan_local,
    "2": module_audit_root,
    "3": module_audit_rules,
    "4": module_audit_daemon,
    "5": module_rule_tester,
    "6": module_category_view,
    "7": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "C": module_compare, "S": module_settings,
    "A": module_about,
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
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
