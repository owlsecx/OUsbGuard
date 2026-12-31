

from __future__ import annotations
from .presence import path_is_file
from .deps import re
from .audit_state import Audit
from .config import CONFIG
from .context import is_group_writable, is_world_writable, mode_str, read_text
from .knowledge import _TMP_DIRS
from .parsers import parse_udev_line

# ═══════════════════════════════════════════════════════════════
# UDEV / UDISKS / DCONF CHECKS
# ═══════════════════════════════════════════════════════════════

_MOUNT_CMD_RE = re.compile(r"\b(mount|udisksctl|systemd-mount|pmount|automount|usbmount|devmon|udiskie)\b")

def check_udev(a: Audit) -> None:
    if not CONFIG.get("check_udev", True):
        return
    for p in a.found.get("udev") or []:
        text = read_text(p)
        d = a.disp(p)
        if text is None:
            a.add("OUG-102", evidence=d, file=d)
            continue
        a.files_read += 1
        if CONFIG.get("check_perms", True) and (is_world_writable(p) or is_group_writable(p)):
            a.add("OUG-095", evidence=d + " mode " + mode_str(p), file=d)
        for no, raw in enumerate(text.splitlines(), 1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            kv = parse_udev_line(s)
            matches = " ".join(k + o + v for k, o, v in kv if o in ("==", "!="))
            usb_ctx = bool(re.search(r'SUBSYSTEMS?==.?"?(usb|block|hidraw|scsi)|ID_BUS==.?"?usb|KERNEL==.?"?(sd|hidraw)',
                                     s)) or "usb" in matches.lower()
            for k, op, v in kv:
                if op not in ("=", ":=", "+="):
                    continue
                if k.startswith("ATTR{authorized") and v.strip() == "1":
                    a.add("OUG-090", evidence=s[:160], file=d, line=no)
                elif k == "RUN" or k.startswith("RUN{"):
                    prog = v.split()[0] if v.split() else ""
                    if usb_ctx and _MOUNT_CMD_RE.search(v):
                        a.add("OUG-091", evidence=s[:160], file=d, line=no)
                    if any(prog == t or prog.startswith(t + "/") for t in _TMP_DIRS):
                        a.add("OUG-094", evidence=prog, file=d, line=no)
                elif k == "MODE" and usb_ctx:
                    try:
                        m = int(v, 8)
                    except ValueError:
                        continue
                    if m & 0o006:
                        a.add("OUG-092", evidence=s[:160], file=d, line=no)
                elif k in ("ENV{UDISKS_AUTO}",) and v == "1":
                    a.add("OUG-093", evidence=s[:160], file=d, line=no)
                elif k in ("ENV{UDISKS_IGNORE}",) and v == "0" and usb_ctx:
                    a.add("OUG-093", evidence=s[:160], file=d, line=no)
    for p in a.found.get("udisks") or []:
        text = read_text(p) or ""
        d = a.disp(p)
        a.files_read += 1
        for no, raw in enumerate(text.splitlines(), 1):
            s = raw.split("#", 1)[0].strip()
            k, sep, v = s.partition("=")
            if not sep:
                continue
            k, opts = k.strip(), {o.strip() for o in v.split(",") if o.strip()}
            if k == "defaults" and not {"nosuid", "nodev"} <= opts:
                a.add("OUG-097", evidence=s, file=d, line=no)
            elif k.endswith("allow") and opts & {"exec", "suid", "dev"}:
                a.add("OUG-097", evidence=s, file=d, line=no)
    for p in a.found.get("dconf") or []:
        if not path_is_file(p):
            continue
        text = read_text(p, 512 * 1024) or ""
        d = a.disp(p)
        section_name = ""
        for no, raw in enumerate(text.splitlines(), 1):
            s = raw.strip()
            if s.startswith("["):
                section_name = s
                continue
            if "media-handling" not in section_name:
                continue
            ss = s.replace(" ", "").lower()
            if ss == "automount=true":
                a.add("OUG-096", evidence=section_name + " " + s, file=d, line=no)
            elif ss in ("automount-open=true", "autorun-never=false"):
                a.add("OUG-098", evidence=section_name + " " + s, file=d, line=no)
