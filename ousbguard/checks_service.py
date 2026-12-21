

from __future__ import annotations
from .deps import Dict, List, Path, os, re
from .audit_state import Audit
from .config import CONFIG
from .context import read_text
from .parsers import install_disables, parse_modprobe

# ═══════════════════════════════════════════════════════════════
# SERVICE / KERNEL CHECKS
# ═══════════════════════════════════════════════════════════════

def check_service(a: Audit) -> None:
    units: List[Path] = a.found.get("units") or []
    enabled, masked = False, False
    for u in units:
        try:
            if u.is_symlink() and os.readlink(u) == "/dev/null":
                masked = True
                continue
        except OSError:
            pass
        if ".wants" in u.parent.name:
            enabled = True
    a.service_enabled = enabled and not masked
    if not a.deployed:
        a.add("OUG-087", evidence="no /etc/usbguard, usbguard-daemon.conf or rules.conf found in " + a.ctx.label)
    elif not a.service_enabled:
        a.add("OUG-086", evidence="usbguard.service " + ("masked" if masked else "not linked in any *.wants/"))

def enforcing(a: Audit) -> bool:
    return bool(a.deployed and a.service_enabled and a.implicit != "allow")

def check_kernel(a: Audit) -> None:
    if not CONFIG.get("check_kernel", True):
        return
    vals: Dict[str, List[str]] = {}
    for p in a.found.get("authorized_default") or []:
        v = (read_text(p, 64) or "").strip()
        vals.setdefault(v, []).append(p.parent.name)
    if vals:
        desc = "; ".join(k + "→" + ",".join(v[:6]) + ("…" if len(v) > 6 else "") for k, v in sorted(vals.items()))
        a.add("OUG-081", evidence="authorized_default " + desc)
        auto = vals.get("1", []) + vals.get("-1", [])
        if auto and not enforcing(a):
            a.add("OUG-080", evidence="authorized_default=1 on " + ", ".join(auto[:8]))
    # kernel command line
    for p in a.found.get("cmdline") or []:
        text = read_text(p) or ""
        for no, line in enumerate(text.splitlines(), 1):
            if line.strip().startswith("#"):
                continue
            m = re.search(r"usbcore\.authorized_default=(-?\d)", line)
            if m and m.group(1) in ("1", "-1"):
                a.add("OUG-085", evidence=m.group(0), file=a.disp(p), line=no)
    # modprobe
    texts = []
    for p in a.found.get("modprobe") or []:
        t = read_text(p)
        if t is not None:
            texts.append((a.disp(p), t))
            a.files_read += 1
    mp = parse_modprobe(texts)
    bl, ins = mp["blacklist"], mp["install"]
    st_ins = ins.get("usb_storage")
    if st_ins and install_disables(st_ins[2]):
        a.storage_disabled = True
        a.add("OUG-104", evidence="install usb-storage " + st_ins[2], file=st_ins[0], line=st_ins[1])
    elif st_ins:
        a.add("OUG-089", evidence="install usb-storage " + st_ins[2], file=st_ins[0], line=st_ins[1])
    elif "usb_storage" in bl:
        b = bl["usb_storage"]
        a.add("OUG-083", evidence=b[2], file=b[0], line=b[1])
    else:
        sev = "high" if any(f["rule"] == "OUG-039" and f["severity"] in ("high", "critical") for f in a.findings) \
            else None
        a.add("OUG-082", evidence="no blacklist/install entry for usb-storage in " + str(len(texts)) +
              " modprobe file(s)", severity=sev)
    if (a.storage_disabled or "usb_storage" in bl) and not (
            ("uas" in ins and install_disables(ins["uas"][2])) or "uas" in bl):
        a.add("OUG-084", evidence="usb-storage disabled, uas not")
    dma = [m for m in ("firewire_core", "firewire_ohci", "thunderbolt")
           if not (m in bl or (m in ins and install_disables(ins[m][2])))]
    if len(dma) == 3:
        a.add("OUG-088", evidence="not disabled: " + ", ".join(dma))
