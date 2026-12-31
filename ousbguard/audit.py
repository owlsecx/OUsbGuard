

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple
from .audit_state import Audit
from .checks_daemon import check_daemon
from .checks_ipc import check_ipc
from .checks_rules import check_rules, load_rules
from .checks_service import check_kernel, check_service
from .checks_udev import check_udev
from .constants import __version__
from .context import Ctx, mask_text
from .discovery import discover
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .rules import finding
from .rules_parser import parse_rules_text
from .ui import C, stamp

# ═══════════════════════════════════════════════════════════════
# SUMMARY, SCORING & DRIVER
# ═══════════════════════════════════════════════════════════════

def audit_summary(a: Audit) -> Dict[str, Any]:
    allows = [r for r in a.rules if r["target"] == "allow"]
    hashed = [r for r in allows if "hash" in r["attrs"]]
    s: Dict[str, Any] = {
        "role": "usbguard host" if a.deployed else "no usbguard",
        "daemon_conf": a.daemon_disp or "-",
        "implicit_target": a.dval("ImplicitPolicyTarget", "(default block)") if a.daemon else "-",
        "present_policy": a.dval("PresentDevicePolicy", "(default apply-policy)") if a.daemon else "-",
        "inserted_policy": a.dval("InsertedDevicePolicy", "(default apply-policy)") if a.daemon else "-",
        "rule_files": len(a.rule_files),
        "rules": str(len(a.rules)) + " (" + str(len(allows)) + " allow, " +
                 str(sum(1 for r in a.rules if r["target"] in ("block", "reject"))) + " block/reject)",
        "hash_pinned": (str(int(100 * len(hashed) / len(allows))) + "%") if allows else "-",
        "service": {True: "enabled", False: "not enabled", None: "?"}[a.service_enabled],
        "usb_storage": "disabled" if a.storage_disabled else "loadable",
        "files_read": a.files_read,
    }
    return s

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        fn()
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OUG-101", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

_CHECKS: List[Tuple[str, Any]] = [
    ("daemon", check_daemon),
    ("ipc", check_ipc),
    ("rules-load", load_rules),
    ("rules", check_rules),
    ("service", check_service),
    ("kernel", check_kernel),
    ("udev", check_udev),
]

def audit_target(ctx: Ctx, daemon_conf: Optional[Path] = None,
                 rule_files: Optional[List[Path]] = None, label: str = "") -> Dict[str, Any]:
    """Run every check against one host / offline root and return a report dict."""
    found = discover(ctx, daemon_conf, rule_files)
    a = Audit(ctx, found)
    for name, fn in _CHECKS:
        _safe_run(a.findings, lambda fn=fn: fn(a), name)
    a.add("OUG-100", evidence=str(a.files_read) + " file(s) read; " + str(len(a.rules)) + " rule(s); " +
          str(len(found.get("udev") or [])) + " udev, " + str(len(found.get("modprobe") or [])) + " modprobe file(s)")
    ff = sort_findings(dedupe(a.findings))
    target = label or (ctx.label if not (daemon_conf or rule_files) else
                       ", ".join(ctx.display(p) for p in ([daemon_conf] if daemon_conf else []) + (rule_files or [])))
    return {"target": target, "path": str(ctx.root or "/"), "role": "usbguard" if a.deployed else "none",
            "kind": "usbguard", "summary": audit_summary(a), "findings": ff, "score": compute_score(ff),
            "_rules": a.rules}

def build_result(reports: List[Dict[str, Any]], root: Optional[str] = None) -> Dict[str, Any]:
    allf = [f for r in reports for f in r["findings"]]
    for r in reports:
        r.pop("_rules", None)
    return {"tool": "OUsbGuard", "version": __version__, "generated": stamp(), "root": root or "",
            "reports": reports, "overall": compute_score(allf)}

def audit_rules_text(text: str, name: str = "<pasted>") -> Dict[str, Any]:
    """Audit a rule set given as text (rule tester / stdin) — no host context."""
    ctx = Ctx(None)
    a = Audit(ctx, {"daemon": None, "rules": []})
    rules, errors = parse_rules_text(text, name)
    for ln, raw, msg in errors:
        a.add("OUG-053", evidence=msg + " :: " + mask_text(raw)[:120], file=name, line=ln)
    a.rules = rules
    a.rule_files = [Path(name)]
    _safe_run(a.findings, lambda: check_rules(a), "rules")
    ff = sort_findings(dedupe(a.findings))
    rep = {"target": name, "path": name, "role": "rules only", "kind": "rules",
           "summary": {"role": "rules only", "rules": len(rules)}, "findings": ff, "score": compute_score(ff)}
    return build_result([rep])


def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
