

from __future__ import annotations
from .deps import Dict, List, Set, Tuple, re
from .knowledge import IPC_PRIVS, IPC_SECTIONS

# ═══════════════════════════════════════════════════════════════
# DAEMON CONFIG / IPC / MODPROBE / UDEV PARSERS
# ═══════════════════════════════════════════════════════════════

def parse_kv(text: str) -> Tuple[Dict[str, str], Dict[str, int], List[Tuple[str, int]]]:
    """key=value parser (usbguard-daemon.conf). Returns values, line numbers, duplicates."""
    vals: Dict[str, str] = {}
    lines: Dict[str, int] = {}
    dups: List[Tuple[str, int]] = []
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if "=" not in s:
            dups.append((s, no))
            continue
        k, _, v = s.partition("=")
        k, v = k.strip(), v.strip().strip('"').strip("'")
        if k in vals:
            dups.append((k, no))
        vals[k] = v
        lines[k] = no
    return vals, lines, dups

def parse_ipc_file(text: str) -> Tuple[Dict[str, Set[str]], List[Tuple[int, str]]]:
    perms: Dict[str, Set[str]] = {}
    bad: List[Tuple[int, str]] = []
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        sec, sep, pv = s.partition("=")
        sec = sec.strip()
        privs = {p.strip() for p in pv.split(",") if p.strip()}
        if not sep or sec not in IPC_SECTIONS or not privs <= IPC_PRIVS:
            bad.append((no, s))
            continue
        perms.setdefault(sec, set()).update(privs)
    return perms, bad

def norm_mod(m: str) -> str:
    return m.strip().replace("-", "_")

def parse_modprobe(texts: List[Tuple[str, str]]) -> Dict[str, Dict[str, Tuple[str, int, str]]]:
    """Return {'blacklist': {mod: (file,line,raw)}, 'install': {mod: (file,line,cmd)}}."""
    out: Dict[str, Dict[str, Tuple[str, int, str]]] = {"blacklist": {}, "install": {}}
    for disp, text in texts:
        for no, raw in enumerate(text.splitlines(), 1):
            s = raw.split("#", 1)[0].strip()
            if not s:
                continue
            parts = s.split(None, 2)
            if len(parts) >= 2 and parts[0] == "blacklist":
                out["blacklist"][norm_mod(parts[1])] = (disp, no, s)
            elif len(parts) >= 3 and parts[0] == "install":
                out["install"][norm_mod(parts[1])] = (disp, no, parts[2].strip())
    return out

def install_disables(cmd: str) -> bool:
    c = cmd.strip()
    return bool(re.fullmatch(r"(/usr)?/bin/(true|false)|/bin/sh\s+-c\s+['\"]?(exit\s+1|false|true)['\"]?|"
                             r"(/usr)?/sbin/nologin", c))

def parse_udev_line(s: str) -> List[Tuple[str, str, str]]:
    """Split a udev rule into (key, operator, value) triples."""
    out = []
    for m in re.finditer(r'([A-Za-z_]+(?:\{[^}]*\})?)\s*(==|!=|\+=|-=|:=|=)\s*"((?:[^"\\]|\\.)*)"', s):
        out.append((m.group(1), m.group(2), m.group(3)))
    return out
