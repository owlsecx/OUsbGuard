

from __future__ import annotations
from .presence import path_exists, path_is_dir
from .deps import stat
from .audit_state import Audit
from .checks_permissions import check_policy_file_perms
from .context import file_mode, is_world_writable, mode_str, read_text
from .knowledge import DAEMON_KEYS, _TMP_DIRS
from .parsers import parse_kv

# ═══════════════════════════════════════════════════════════════
# DAEMON CONFIGURATION CHECKS
# ═══════════════════════════════════════════════════════════════

def check_daemon(a: Audit) -> None:
    p = a.found.get("daemon")
    if not p:
        a.add("OUG-018", evidence="searched /etc/usbguard/usbguard-daemon.conf")
        return
    text = read_text(p)
    d = a.disp(p)
    a.daemon_disp = d
    if text is None:
        a.add("OUG-102", evidence=d, file=d)
        return
    a.files_read += 1
    check_policy_file_perms(a, p, "daemon")
    vals, lines, dups = parse_kv(text)
    a.daemon, a.daemon_lines = vals, lines
    for k, ln in dups:
        a.add("OUG-019", evidence=k + " (repeated or malformed)", file=d, line=ln)
    for k in vals:
        if k not in DAEMON_KEYS:
            a.add("OUG-019", evidence="unknown key " + k, file=d, line=lines[k])
            continue
        allowed = DAEMON_KEYS[k]
        if allowed and vals[k] not in allowed:
            a.add("OUG-006", evidence=k + "=" + vals[k] + "  (valid: " + "|".join(sorted(allowed)) + ")",
                  file=d, line=lines[k])
    ipt = vals.get("ImplicitPolicyTarget")
    if ipt is None:
        a.add("OUG-002", file=d)
    elif ipt == "allow":
        a.add("OUG-001", evidence="ImplicitPolicyTarget=allow", file=d, line=a.dline("ImplicitPolicyTarget"))
    pdp = vals.get("PresentDevicePolicy", "apply-policy")
    if pdp == "allow":
        a.add("OUG-003", evidence="PresentDevicePolicy=allow", file=d, line=a.dline("PresentDevicePolicy"))
    elif pdp == "keep":
        a.add("OUG-004", evidence="PresentDevicePolicy=keep", file=d, line=a.dline("PresentDevicePolicy"))
    pcp = vals.get("PresentControllerPolicy")
    if pcp == "allow":
        a.add("OUG-007", evidence="PresentControllerPolicy=allow", file=d, line=a.dline("PresentControllerPolicy"))
    elif pcp == "keep":
        a.add("OUG-007", evidence="PresentControllerPolicy=keep", file=d, line=a.dline("PresentControllerPolicy"),
              severity="low")
    idp = vals.get("InsertedDevicePolicy")
    if idp in ("block", "reject"):
        a.add("OUG-005", evidence="InsertedDevicePolicy=" + idp, file=d, line=a.dline("InsertedDevicePolicy"))
    ad = vals.get("AuthorizedDefault")
    if ad == "all":
        a.add("OUG-008", evidence="AuthorizedDefault=all", file=d, line=a.dline("AuthorizedDefault"))
    elif ad in ("keep", "internal"):
        a.add("OUG-009", evidence="AuthorizedDefault=" + ad, file=d, line=a.dline("AuthorizedDefault"))
    if vals.get("RestoreControllerDeviceState", "false") == "true":
        a.add("OUG-010", evidence="RestoreControllerDeviceState=true", file=d,
              line=a.dline("RestoreControllerDeviceState"))
    if vals.get("DeviceManagerBackend") == "umockdev":
        a.add("OUG-011", evidence="DeviceManagerBackend=umockdev", file=d, line=a.dline("DeviceManagerBackend"))
    if vals.get("HidePII", "false") != "true":
        a.add("OUG-014", evidence="HidePII=" + vals.get("HidePII", "(unset → false)"), file=d,
              line=a.dline("HidePII"))
    check_audit_backend(a, d)
    if (ipt in (None, "block", "reject") and pdp in ("apply-policy", "block", "reject")):
        a.add("OUG-103", evidence="ImplicitPolicyTarget=" + (ipt or "block (default)") +
              ", PresentDevicePolicy=" + pdp, file=d)


def check_audit_backend(a: Audit, d: str) -> None:
    ab = a.dval("AuditBackend")
    if not ab:
        a.add("OUG-015", evidence="AuditBackend unset", file=d)
        return
    if ab == "FileAudit":
        ap = a.dval("AuditFilePath")
        if not ap:
            a.add("OUG-016", evidence="AuditBackend=FileAudit", file=d, line=a.dline("AuditBackend"))
        else:
            if any(ap == t or ap.startswith(t + "/") for t in _TMP_DIRS):
                a.add("OUG-017", evidence="AuditFilePath=" + ap, file=d, line=a.dline("AuditFilePath"))
            else:
                rp = a.ctx.real(ap)
                for q in (rp, rp.parent):
                    if path_exists(q) and is_world_writable(q) and not (path_is_dir(q) and
                                                                    (file_mode(q) or 0) & stat.S_ISVTX):
                        a.add("OUG-017", evidence=a.disp(q) + " mode " + mode_str(q), file=d,
                              line=a.dline("AuditFilePath"))
                        break
    a.add("OUG-105", evidence="AuditBackend=" + ab, file=d, line=a.dline("AuditBackend"))
