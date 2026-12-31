

from __future__ import annotations
from .deps import List, Path, json, os, shutil, tempfile
from .audit import audit_rules_text, audit_target, build_result, worst_severity
from .config import CONFIG
from .context import Ctx, mask_secret
from .export import EXPORTERS
from .finding_model import sev_at_least
from .render import render_result
from .rules import RULES
from .templates import _T_DAEMON, _T_MODPROBE, harden_rules
from .ui import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_HASHES: List[str] = [
    "jEP/6WzviqdJ5VSeTUY8PatCNBKeaREvo2OqdplND/o=", "LwWrqbFXBVA0bTpcbWkGxNn8ZWdBcBbPgW5kvkVpAqI=",
    "7wFuUGB+LhjeLvp7/Tbai+gnK4YXIumNFRWdQh+OhBE=", "jyzC1giTa0jRX1Ch3IEuCMHwI4U2ddna13gvt3SukfI=",
]
_DEMO_SERIALS: List[str] = ["SN-77AB91CD33", "4C530001090313", "ABCDEF0123456789"]

def _w(root: Path, rel: str, text: str, mode: int = 0o644) -> Path:
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_weak(root: Path) -> None:
    h, s = _DEMO_HASHES, _DEMO_SERIALS
    _w(root, "etc/usbguard/usbguard-daemon.conf", "\n".join([
        "# OUsbGuard demo — deliberately insecure daemon configuration",
        "RuleFile=/etc/usbguard/rules.conf",
        "ImplicitPolicyTarget=allow",
        "PresentDevicePolicy=allow",
        "PresentControllerPolicy=keep",
        "InsertedDevicePolicy=apply-policy",
        "AuthorizedDefault=all",
        "RestoreControllerDeviceState=true",
        "IPCAllowedUsers=root alice bob",
        "IPCAllowedGroups=wheel plugdev",
        "IPCAccessControlFiles=/etc/usbguard/IPCAccessControl.d/",
        "HidePII=false", ""]), 0o666)
    _w(root, "etc/usbguard/rules.conf", "\n".join([
        "# OUsbGuard demo — weak rule set",
        'allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" hash "' + h[0] + '" with-interface 09:00:00',
        "allow id 046d:* with-interface 03:01:01",
        "allow with-interface one-of { 03:00:01 08:06:50 }",
        "allow id 0781:5581",
        "allow id *:* with-interface equals { 02:06:00 0a:00:00 }",
        'allow name "Teensy Keyboard"',
        'allow via-port "1-2"',
        'allow id 1234:5678 hash "short-hash"',
        "allow with-interface one-of { 08:*:* 09:*:* }",
        "block with-interface 08:*:*",
        "allow id 0781:5581",
        'allow id abcd:ef01 hash "' + h[1] + '" with-interface 03:01:01 if true',
        'allow id 1a2b:3c4d serial "' + s[0] + '" with-interface 03:01:01',
        'allow id 1234:5678 colour "red"',
        "allow with-interface { 03:00:01",
        "allow", ""]), 0o666)
    _w(root, "etc/usbguard/IPCAccessControl.d/alice", "Devices=modify,list\nParameters=modify\nALL=list\nFoo=bar\n", 0o644)
    _w(root, "etc/usbguard/IPCAccessControl.d/:plugdev", "Policy=modify,list\n", 0o644)
    os.chmod(root / "etc/usbguard/IPCAccessControl.d", 0o777)
    _w(root, "sys/bus/usb/devices/usb1/authorized_default", "1\n")
    _w(root, "sys/bus/usb/devices/usb2/authorized_default", "1\n")
    _w(root, "etc/modprobe.d/usb.conf", "blacklist usb-storage\n")
    _w(root, "etc/default/grub", 'GRUB_CMDLINE_LINUX="quiet usbcore.authorized_default=1"\n')
    _w(root, "etc/udev/rules.d/99-usb.rules", "\n".join([
        '# demo — dangerous udev rules',
        'ACTION=="add", SUBSYSTEM=="usb", ATTR{authorized}="1"',
        'ACTION=="add", SUBSYSTEMS=="usb", KERNEL=="sd[a-z][0-9]", RUN+="/usr/bin/systemd-mount --no-block --automount=yes $devnode"',
        'SUBSYSTEM=="usb", MODE="0666"',
        'SUBSYSTEMS=="usb", ENV{UDISKS_AUTO}="1"',
        'SUBSYSTEM=="usb", ACTION=="add", RUN+="/tmp/hook.sh"', ""]), 0o666)
    _w(root, "etc/udisks2/mount_options.conf", "[defaults]\ndefaults=rw\nvfat_allow=uid=,gid=,exec\n")
    _w(root, "etc/dconf/db/local.d/00-media",
       "[org/gnome/desktop/media-handling]\nautomount=true\nautorun-never=false\n")

def _demo_hard(root: Path) -> None:
    h, s = _DEMO_HASHES, _DEMO_SERIALS
    _w(root, "etc/usbguard/usbguard-daemon.conf", _T_DAEMON, 0o600)
    _w(root, "etc/usbguard/rules.conf", "\n".join([
        "# OUsbGuard demo — hardened rule set",
        "reject with-interface one-of { 02:*:* 0a:*:* e0:*:* }",
        'allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" hash "' + h[0] +
        '" parent-hash "' + h[1] + '" with-interface 09:00:00 with-connect-type ""',
        'allow id 046d:c52b serial "' + s[2] + '" name "USB Receiver" hash "' + h[2] +
        '" with-interface equals { 03:01:01 03:01:02 } with-connect-type "hotplug"',
        'allow id 0781:5581 serial "' + s[1] + '" hash "' + h[3] + '" with-interface 08:06:50', ""]), 0o600)
    (root / "etc/usbguard/rules.d").mkdir(parents=True, exist_ok=True)
    (root / "etc/usbguard/IPCAccessControl.d").mkdir(parents=True, exist_ok=True)
    os.chmod(root / "etc/usbguard/IPCAccessControl.d", 0o700)
    os.chmod(root / "etc/usbguard/rules.d", 0o700)
    os.chmod(root / "etc/usbguard", 0o700)
    wants = root / "etc/systemd/system/multi-user.target.wants"
    wants.mkdir(parents=True, exist_ok=True)
    os.symlink("/usr/lib/systemd/system/usbguard.service", wants / "usbguard.service")
    _w(root, "sys/bus/usb/devices/usb1/authorized_default", "0\n")
    _w(root, "etc/modprobe.d/ousbguard-usb.conf", _T_MODPROBE)
    _w(root, "etc/default/grub", 'GRUB_CMDLINE_LINUX="quiet usbcore.authorized_default=0"\n')
    _w(root, "etc/udev/rules.d/50-logitech.rules",
       'SUBSYSTEM=="usb", ATTR{idVendor}=="046d", MODE="0660", GROUP="plugdev"\n')
    _w(root, "etc/udisks2/mount_options.conf", "[defaults]\ndefaults=nosuid,nodev,noexec\n")
    _w(root, "etc/dconf/db/local.d/00-media",
       "[org/gnome/desktop/media-handling]\nautomount=false\nautorun-never=true\n")

_DEMO_EXPECT: List[str] = [
    "OUG-001", "OUG-003", "OUG-007", "OUG-008", "OUG-010", "OUG-014", "OUG-015", "OUG-020", "OUG-021",
    "OUG-023", "OUG-024", "OUG-025", "OUG-026", "OUG-027", "OUG-028", "OUG-030", "OUG-031", "OUG-032",
    "OUG-033", "OUG-034", "OUG-035", "OUG-036", "OUG-037", "OUG-038", "OUG-039", "OUG-041", "OUG-043",
    "OUG-045", "OUG-047", "OUG-050", "OUG-052", "OUG-053", "OUG-054", "OUG-055", "OUG-059", "OUG-070",
    "OUG-072", "OUG-074", "OUG-080", "OUG-083", "OUG-084", "OUG-085", "OUG-086", "OUG-088", "OUG-090",
    "OUG-091", "OUG-092", "OUG-093", "OUG-094", "OUG-095", "OUG-096", "OUG-097", "OUG-098",
]
_DEMO_EXPECT_PASS: List[str] = ["OUG-103", "OUG-104", "OUG-105", "OUG-106", "OUG-107"]

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ousbguard-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        weak, hard = tmp / "weak", tmp / "hard"
        _demo_weak(weak)
        _demo_hard(hard)
        res_w = build_result([audit_target(Ctx(str(weak)), label="demo-weak")], str(weak))
        res_h = build_result([audit_target(Ctx(str(hard)), label="demo-hardened")], str(hard))
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        section("weak host — expected detections")
        got = {f["rule"] for f in res_w["reports"][0]["findings"]}
        for rid in _DEMO_EXPECT:
            if rid in got:
                ok(rid + "  detected — " + RULES[rid]["title"])
            else:
                err(rid + "  MISSED   — " + RULES[rid]["title"]); missed.append(rid)
        g = res_w["reports"][0]["score"]["grade"]
        if g != "F":
            err("weak host graded " + g + " (expected F)"); missed.append("grade-weak")
        section("hardened host — no medium/high/critical, pass markers present")
        rep = res_h["reports"][0]
        bad = [f for f in rep["findings"] if f["severity"] in ("critical", "high", "medium")]
        for f in bad:
            err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
        if bad:
            missed.append("hardened-fp")
        else:
            ok("hardened host clean (grade " + rep["score"]["grade"] + ", score " + str(rep["score"]["score"]) + ")")
        goth = {f["rule"] for f in rep["findings"]}
        for rid in _DEMO_EXPECT_PASS:
            if rid in goth:
                ok(rid + "  recognised — " + RULES[rid]["title"])
            else:
                err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("rewrite advisor")
        rewritten = harden_rules((weak / "etc/usbguard/rules.conf").read_text(), "rules.conf")
        rr = audit_rules_text(rewritten, "rewritten")
        worst = worst_severity(rr)
        if sev_at_least(worst, "high") and worst != "pass":
            err("rewritten rule set still has " + worst + " findings"); missed.append("rewrite")
        else:
            ok("rewritten rule set has no high/critical findings (worst: " + worst + ")")
        section("exports & secret masking")
        secrets = _DEMO_HASHES + _DEMO_SERIALS
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [x for x in secrets if x in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no hash/serial leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — " + str(len(_DEMO_EXPECT)) + " expected detections present, hardened host clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
