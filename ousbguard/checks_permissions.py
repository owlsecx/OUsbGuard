

from __future__ import annotations
from .deps import Path
from .audit_state import Audit
from .config import CONFIG
from .context import expected_owner, is_group_writable, is_world_readable, is_world_writable, mode_str, owner_uid

# ═══════════════════════════════════════════════════════════════
# PERMISSION CHECKS
# ═══════════════════════════════════════════════════════════════

def check_policy_file_perms(a: Audit, p: Path, kind: str) -> None:
    """kind: rules | daemon | dir"""
    if not CONFIG.get("check_perms", True):
        return
    d = a.disp(p)
    ev = d + " mode " + mode_str(p)
    if kind == "rules":
        if is_world_writable(p):
            a.add("OUG-070", evidence=ev, file=d)
        elif is_group_writable(p):
            a.add("OUG-071", evidence=ev, file=d)
        if is_world_readable(p):
            a.add("OUG-072", evidence=ev, file=d)
    elif kind == "daemon":
        if is_world_writable(p) or is_group_writable(p):
            a.add("OUG-074", evidence=ev, file=d)
        elif is_world_readable(p):
            a.add("OUG-075", evidence=ev, file=d)
    elif kind == "dir":
        if is_world_writable(p) or is_group_writable(p):
            a.add("OUG-076", evidence=ev, file=d)
    uid = owner_uid(p)
    exp = expected_owner(a.ctx)
    if uid is not None and uid != exp:
        a.add("OUG-073", evidence=d + " uid " + str(uid) + " (expected " + str(exp) + ")", file=d)
