

from __future__ import annotations
from .deps import Dict, Optional, Set, re

# ═══════════════════════════════════════════════════════════════
# USB KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

USB_CLASSES: Dict[str, str] = {
    "00": "per-interface", "01": "audio", "02": "CDC comms / network", "03": "HID",
    "05": "physical", "06": "still image", "07": "printer", "08": "mass storage", "09": "hub",
    "0a": "CDC data", "0b": "smart card", "0d": "content security", "0e": "video",
    "0f": "personal healthcare", "10": "audio/video", "11": "billboard", "12": "USB-C bridge",
    "dc": "diagnostic", "e0": "wireless controller", "ef": "miscellaneous", "fe": "application specific",
    "ff": "vendor specific",
}

NETWORK_CLASSES: Set[str] = {"02", "0a", "e0:01:03", "ef:04"}
CAPTURE_CLASSES: Set[str] = {"01", "0e", "10"}
BROAD_GROUPS: Set[str] = {"users", "wheel", "plugdev", "staff", "sudo", "adm", "everyone", "domain users",
                          "admin", "admins", "video", "audio", "input", "dialout", "lp", "netdev",
                          "systemd-journal", "nogroup", "nobody"}

RULE_TARGETS: Set[str] = {"allow", "block", "reject", "match", "device"}
RULE_ATTRS: Set[str] = {"id", "hash", "parent-hash", "name", "serial", "via-port", "with-interface",
                        "with-connect-type", "if", "label"}
SET_OPS: Set[str] = {"all-of", "one-of", "none-of", "equals", "equals-ordered", "match-all"}

DAEMON_KEYS: Dict[str, Optional[Set[str]]] = {
    "RuleFile": None, "RuleFolder": None,
    "ImplicitPolicyTarget": {"allow", "block", "reject"},
    "PresentDevicePolicy": {"allow", "block", "reject", "keep", "apply-policy"},
    "PresentControllerPolicy": {"allow", "block", "reject", "keep", "apply-policy"},
    "InsertedDevicePolicy": {"block", "reject", "apply-policy"},
    "AuthorizedDefault": {"keep", "none", "all", "internal"},
    "RestoreControllerDeviceState": {"true", "false"},
    "DeviceManagerBackend": {"uevent", "umockdev"},
    "IPCAllowedUsers": None, "IPCAllowedGroups": None, "IPCAccessControlFiles": None,
    "DeviceRulesWithPort": {"true", "false"},
    "AuditBackend": {"FileAudit", "LinuxAudit"},
    "AuditFilePath": None, "HidePII": {"true", "false"},
}

IPC_SECTIONS: Set[str] = {"ALL", "Devices", "Policy", "Parameters", "Exceptions"}
IPC_PRIVS: Set[str] = {"list", "modify", "listen"}

_HASH_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
_ID_RE = re.compile(r"^([0-9a-fA-F]{4}|\*):([0-9a-fA-F]{4}|\*)$")
_IFACE_RE = re.compile(r"^([0-9a-fA-F]{2}|\*):([0-9a-fA-F]{2}|\*):([0-9a-fA-F]{2}|\*)$")
_TMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm", "/home", "/run/user")

def iface_class(v: str) -> str:
    return v.split(":")[0].lower() if v else ""

def iface_desc(v: str) -> str:
    c = iface_class(v)
    if c == "*":
        return "any"
    return USB_CLASSES.get(c, "class " + c)

def iface_is_network(v: str) -> bool:
    v = v.lower()
    c = iface_class(v)
    if c in ("02", "0a"):
        return True
    if v.startswith("e0:01:03") or v.startswith("ef:04"):
        return True
    return False

def iface_is_keyboard(v: str) -> bool:
    p = (v.lower().split(":") + ["*", "*"])[:3]
    if p[0] != "03":
        return False
    return p[2] in ("01", "*") and p[1] in ("01", "00", "*")
