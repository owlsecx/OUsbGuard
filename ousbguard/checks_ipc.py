

from __future__ import annotations
from .presence import path_entries, path_is_dir, path_is_file
from .deps import List, Path, re
from .audit_state import Audit
from .config import CONFIG
from .context import is_group_writable, is_world_writable, mode_str, read_text
from .knowledge import BROAD_GROUPS
from .parsers import parse_ipc_file

# ═══════════════════════════════════════════════════════════════
# IPC ACCESS CONTROL CHECKS
# ═══════════════════════════════════════════════════════════════

def _split_list(v: str) -> List[str]:
    return [x for x in re.split(r"[\s,]+", v or "") if x]

def check_ipc(a: Audit) -> None:
    if not a.found.get("daemon"):
        return
    d = a.daemon_disp
    users = _split_list(a.dval("IPCAllowedUsers"))
    groups = _split_list(a.dval("IPCAllowedGroups"))
    acf = a.dval("IPCAccessControlFiles")
    if not users and not groups and not acf:
        a.add("OUG-022", evidence="IPCAllowedUsers / IPCAllowedGroups / IPCAccessControlFiles unset", file=d)
    non_root = [u for u in users if u not in ("root", "0")]
    lim = int(CONFIG.get("max_ipc_users", 2))
    if any(u in ("*", "ALL", "all") for u in users) or len(non_root) >= lim:
        a.add("OUG-020", evidence="IPCAllowedUsers=" + " ".join(users), file=d, line=a.dline("IPCAllowedUsers"))
    broad = [g for g in groups if g.lower() in BROAD_GROUPS or g in ("*", "ALL")]
    if broad:
        a.add("OUG-021", evidence="IPCAllowedGroups includes " + ", ".join(broad), file=d,
              line=a.dline("IPCAllowedGroups"))
    if users and not non_root and not groups:
        a.add("OUG-107", evidence="IPCAllowedUsers=" + " ".join(users), file=d)
    if not acf:
        return
    dp = a.ctx.real(acf)
    a.found["ipc_dir"] = dp
    if not path_is_dir(dp):
        return
    if CONFIG.get("check_perms", True) and (is_world_writable(dp) or is_group_writable(dp)):
        a.add("OUG-025", evidence=a.disp(dp) + " mode " + mode_str(dp), file=a.disp(dp))
    try:
        entries = sorted(x for x in path_entries(dp) if path_is_file(x))
    except OSError:
        entries = []
    for f in entries[:200]:
        check_ipc_file(a, f)

def check_ipc_file(a: Audit, f: Path) -> None:
    fd = a.disp(f)
    text = read_text(f)
    if text is None:
        a.add("OUG-102", evidence=fd, file=fd)
        return
    a.files_read += 1
    if CONFIG.get("check_perms", True) and (is_world_writable(f) or is_group_writable(f)):
        a.add("OUG-025", evidence=fd + " mode " + mode_str(f), file=fd)
    name = f.name
    is_group = name.startswith(":")
    principal = name[1:] if is_group else name
    perms, bad = parse_ipc_file(text)
    a.ipc[name] = perms
    for no, s in bad:
        a.add("OUG-026", evidence=s, file=fd, line=no)
    if is_group and principal.lower() in BROAD_GROUPS:
        a.add("OUG-027", evidence="group " + principal, file=fd)
    if principal in ("root", "0") and not is_group:
        return
    who = ("group " if is_group else "user ") + principal
    if "ALL" in perms:
        a.add("OUG-028", evidence=who + ": ALL=" + ",".join(sorted(perms["ALL"])), file=fd)
    for sec in ("Devices", "Policy"):
        if "modify" in perms.get(sec, set()) or "modify" in perms.get("ALL", set()):
            a.add("OUG-023", evidence=who + ": " + sec + "=modify", file=fd)
    if "modify" in perms.get("Parameters", set()) or "modify" in perms.get("ALL", set()):
        a.add("OUG-024", evidence=who + ": Parameters=modify", file=fd)
