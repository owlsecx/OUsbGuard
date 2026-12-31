

from __future__ import annotations
from .presence import path_exists, path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path
from .config import CONFIG
from .context import Ctx

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

def _safe_is(p, kind: str) -> bool:
    """Path.is_file()/is_dir()/exists() that treat unreadable paths as absent instead of raising."""
    try:
        if kind == "f":
            return path_is_file(p)
        if kind == "d":
            return path_is_dir(p)
        if kind == "l":
            return p.is_symlink()
        return path_exists(p)
    except OSError:
        return False


def _safe_list(fn):
    """Materialise a directory listing, returning [] when the directory cannot be read."""
    try:
        return list(fn())
    except OSError:
        return []


def _glob(ctx: Ctx, pattern: str, limit: int) -> List[Path]:
    base = ctx.real("/")
    try:
        res = _safe_list(lambda: sorted(base.glob(pattern.lstrip("/"))))
    except (OSError, ValueError):
        return []
    return res[:limit]

def discover(ctx: Ctx, daemon_conf: Optional[Path] = None,
             rule_files: Optional[List[Path]] = None) -> Dict[str, Any]:
    """Locate every artefact relevant to the audit inside ctx."""
    lim = int(CONFIG.get("max_files", 600))
    found: Dict[str, Any] = {"daemon": None, "rules": [], "ipc_dir": None, "ipc_files": [],
                             "authorized_default": [], "modprobe": [], "udev": [], "cmdline": [],
                             "units": [], "udisks": [], "dconf": [], "usbguard_dir": None}
    if daemon_conf is not None:
        found["daemon"] = daemon_conf
    else:
        for c in ("/etc/usbguard/usbguard-daemon.conf", "/usr/local/etc/usbguard/usbguard-daemon.conf"):
            p = ctx.real(c)
            if _safe_is(p, "f"):
                found["daemon"] = p
                break
    d = ctx.real("/etc/usbguard")
    if _safe_is(d, "d"):
        found["usbguard_dir"] = d
    if rule_files:
        found["rules"] = list(rule_files)
    found["authorized_default"] = _glob(ctx, "sys/bus/usb/devices/*/authorized_default", lim)
    for pat in ("etc/modprobe.d/*.conf", "usr/lib/modprobe.d/*.conf", "lib/modprobe.d/*.conf",
                "run/modprobe.d/*.conf"):
        found["modprobe"] += _glob(ctx, pat, lim)
    for pat in ("etc/udev/rules.d/*.rules", "run/udev/rules.d/*.rules"):
        found["udev"] += _glob(ctx, pat, lim)
    for c in ("/etc/default/grub", "/etc/kernel/cmdline", "/boot/cmdline.txt", "/boot/firmware/cmdline.txt"):
        p = ctx.real(c)
        if _safe_is(p, "f"):
            found["cmdline"].append(p)
    if not ctx.root and _safe_is(Path("/proc/cmdline"), "f"):
        found["cmdline"].append(Path("/proc/cmdline"))
    found["units"] = ([p for d in _glob(ctx, "etc/systemd/system/*.wants", 200)
                       for p in (d / "usbguard.service",) if _safe_is(p, "l") or _safe_is(p, "e")] +
                      [p for p in (ctx.real("/etc/systemd/system/usbguard.service"),) if _safe_is(p, "e") or _safe_is(p, "l")])
    p = ctx.real("/etc/udisks2/mount_options.conf")
    if _safe_is(p, "f"):
        found["udisks"].append(p)
    found["dconf"] = _glob(ctx, "etc/dconf/db/*.d/*", lim)
    return found
