

from __future__ import annotations
from .presence import path_entries, path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path, Tuple
from .audit_state import Audit
from .checks_permissions import check_policy_file_perms
from .config import CONFIG
from .context import mask_text, read_text
from .knowledge import CAPTURE_CLASSES, _HASH_RE, iface_class, iface_desc, iface_is_keyboard, iface_is_network
from .rules_parser import parse_rules_text, rule_covers, rule_id_kind, rule_ifaces, rule_signature

# ═══════════════════════════════════════════════════════════════
# RULE ANALYSIS
# ═══════════════════════════════════════════════════════════════

def analyze_rule(rule: Dict[str, Any]) -> List[Tuple[str, Optional[str], str]]:
    """Return [(rule_id, severity_override, note)] for one parsed rule."""
    out: List[Tuple[str, Optional[str], str]] = []
    if rule["target"] == "match":
        out.append(("OUG-048", None, ""))
        return out
    if rule["target"] != "allow":
        return out
    attrs = rule["attrs"]
    kind = rule_id_kind(rule)
    has_hash = "hash" in attrs
    has_serial = "serial" in attrs
    ifaces = rule_ifaces(rule)
    iface_op = attrs["with-interface"]["op"] if "with-interface" in attrs else ""
    strong = has_hash
    for hv in (attrs.get("hash", {}).get("values", []) + attrs.get("parent-hash", {}).get("values", [])):
        if not _HASH_RE.match(hv):
            out.append(("OUG-055", None, "hash length " + str(len(hv))))
            break
    meaningful = [k for k in attrs if k not in ("label", "if", "id")]
    if kind in ("none", "any") and not meaningful:
        out.append(("OUG-030", None, "matches every device"))
        return out
    cond = attrs.get("if")
    if cond:
        cv = " ".join(cond["values"]).replace(" ", "").lower()
        if cv in ("true", "!false", "random", "!random") or cv.startswith("random("):
            out.append(("OUG-047", None, "if " + " ".join(cond["values"])))
    if not strong:
        weak_only = set(meaningful)
        if weak_only == {"via-port"} or weak_only == {"via-port", "with-connect-type"}:
            out.append(("OUG-045", None, ""))
        elif weak_only == {"parent-hash"}:
            out.append(("OUG-046", None, ""))
        elif weak_only == {"with-connect-type"}:
            out.append(("OUG-064", None, ""))
        if kind == "any":
            out.append(("OUG-031", None, ""))
        elif kind in ("vendor", "product"):
            out.append(("OUG-032", None, "id " + str(rule.get("id"))))
        elif kind == "specific" and not has_serial:
            out.append(("OUG-033", None, "id " + str(rule.get("id"))))
        elif kind == "none" and "name" in attrs and not has_serial:
            out.append(("OUG-034", None, ""))
        if has_serial:
            out.append(("OUG-035", None, ""))
        if not ifaces:
            out.append(("OUG-036", None, ""))
    # interface semantics
    if ifaces:
        classes = {iface_class(v) for v in ifaces}
        if iface_op == "none-of":
            out.append(("OUG-049", None, "none-of { " + " ".join(ifaces) + " }"))
            return out
        if "*" in classes:
            out.append(("OUG-042", None, ""))
        if iface_op == "one-of" and len(ifaces) >= 2:
            out.append(("OUG-041", None, "one-of { " + " ".join(ifaces) + " }"))
        hid = [v for v in ifaces if iface_class(v) in ("03", "*")]
        others = [v for v in ifaces if iface_class(v) in ("08", "02", "0a", "e0", "ff", "*") or iface_is_network(v)]
        if hid and [v for v in others if v not in hid]:
            out.append(("OUG-038", None, " ".join(ifaces)))
        if not strong:
            kb = [v for v in hid if iface_is_keyboard(v)]
            if kb:
                out.append(("OUG-037", None, ", ".join(kb)))
            elif [v for v in hid if iface_class(v) == "03"]:
                out.append(("OUG-065", None, ", ".join(hid)))
            stor = [v for v in ifaces if iface_class(v) == "08"]
            if stor:
                sev = None if kind in ("none", "any", "vendor", "product") else "medium"
                out.append(("OUG-039", sev, ", ".join(stor)))
            net = [v for v in ifaces if iface_is_network(v)]
            if net:
                out.append(("OUG-043", None, ", ".join(net)))
            if [v for v in ifaces if iface_class(v) == "ff"]:
                out.append(("OUG-044", None, ""))
            cap = [v for v in ifaces if iface_class(v) in CAPTURE_CLASSES]
            if cap:
                out.append(("OUG-057", None, ", ".join(iface_desc(v) for v in cap)))
            if [v for v in ifaces if iface_class(v) == "e0" and not iface_is_network(v)]:
                out.append(("OUG-058", None, ""))
            if "07" in classes:
                out.append(("OUG-061", None, ""))
            if "09" in classes:
                out.append(("OUG-056", None, ""))
        elif "08" in classes:
            out.append(("OUG-040", None, ""))
    elif not strong and kind in ("none", "any", "vendor"):
        # no interface restriction on a weakly identified rule: HID and storage both possible
        out.append(("OUG-037", "high", "no with-interface: keyboard interfaces admitted"))
        out.append(("OUG-039", "medium", "no with-interface: storage interfaces admitted"))
    return out

def _rule_loc(r: Dict[str, Any]) -> Tuple[str, int]:
    return r.get("file", ""), int(r.get("line", 0))

def load_rules(a: Audit) -> None:
    """Resolve the rule sources (explicit files, RuleFile, RuleFolder, defaults) and parse them."""
    files: List[Path] = list(a.found.get("rules") or [])
    if not files:
        rf = a.dval("RuleFile")
        rd = a.dval("RuleFolder")
        if a.found.get("daemon") and not rf and not rd:
            a.add("OUG-012", file=a.daemon_disp)
        cand: List[Path] = []
        if rf:
            p = a.ctx.real(rf)
            if path_is_file(p):
                cand.append(p)
            else:
                a.add("OUG-013", evidence="RuleFile=" + rf, file=a.daemon_disp, line=a.dline("RuleFile"))
        if rd:
            p = a.ctx.real(rd)
            if path_is_dir(p):
                if CONFIG.get("check_perms", True):
                    check_policy_file_perms(a, p, "dir")
                try:
                    cand += sorted(x for x in path_entries(p) if path_is_file(x) and x.suffix == ".conf")
                except OSError:
                    pass
            else:
                a.add("OUG-013", evidence="RuleFolder=" + rd, file=a.daemon_disp, line=a.dline("RuleFolder"),
                      severity="low")
        if not rf and not rd:
            p = a.ctx.real("/etc/usbguard/rules.conf")
            if path_is_file(p):
                cand.append(p)
            rdd = a.ctx.real("/etc/usbguard/rules.d")
            if path_is_dir(rdd):
                try:
                    cand += sorted(x for x in path_entries(rdd) if path_is_file(x) and x.suffix == ".conf")
                except OSError:
                    pass
        files = cand
    ud = a.found.get("usbguard_dir")
    if ud and CONFIG.get("check_perms", True):
        check_policy_file_perms(a, ud, "dir")
    a.rule_files = files
    for p in files:
        d = a.disp(p)
        text = read_text(p)
        if text is None:
            a.add("OUG-102", evidence=d, file=d)
            continue
        a.files_read += 1
        check_policy_file_perms(a, p, "rules")
        rules, errors = parse_rules_text(text, d)
        for ln, raw, msg in errors:
            a.add("OUG-053", evidence=msg + " :: " + mask_text(raw)[:120], file=d, line=ln)
        a.rules.extend(rules)

def check_rules(a: Audit) -> None:
    if not a.rule_files:
        return
    if not a.rules:
        a.add("OUG-062", evidence=", ".join(a.disp(p) for p in a.rule_files)[:200])
        return
    allow_total, allow_hashed = 0, 0
    for r in a.rules:
        f, ln = _rule_loc(r)
        if r.get("bad_id"):
            a.add("OUG-063", evidence=r["bad_id"], file=f, line=ln)
        for u in r.get("unknown", []):
            a.add("OUG-054", evidence=u + " :: " + mask_text(r["text"])[:120], file=f, line=ln)
        if r["target"] == "allow":
            allow_total += 1
            if "hash" in r["attrs"]:
                allow_hashed += 1
        for rid, sev, note in analyze_rule(r):
            ev = mask_text(r["text"])[:160] + ("   [" + note + "]" if note else "")
            a.add(rid, evidence=ev, file=f, line=ln, severity=sev)
    check_ruleset_logic(a)
    if allow_total and allow_total == allow_hashed:
        a.add("OUG-106", evidence=str(allow_total) + " allow rule(s), all with hash")

def check_ruleset_logic(a: Audit) -> None:
    seen: Dict[str, Dict[str, Any]] = {}
    rules = a.rules
    for i, r in enumerate(rules):
        f, ln = _rule_loc(r)
        sig = rule_signature(r)
        if sig in seen:
            o = seen[sig]
            a.add("OUG-050", evidence=mask_text(r["text"])[:120] + "   [first at " + o["file"] + ":" + str(o["line"]) + "]",
                  file=f, line=ln)
            continue
        seen[sig] = r
        if r["target"] == "match":
            continue
        for j in range(i):
            e = rules[j]
            if e["target"] == "match" or rule_signature(e) == sig:
                continue
            if rule_covers(e, r):
                where = e["file"] + ":" + str(e["line"])
                if e["target"] == "allow" and r["target"] in ("block", "reject"):
                    a.add("OUG-052", evidence=mask_text(r["text"])[:100] + "   [shadowed by " + where + "]", file=f, line=ln)
                elif e["target"] == r["target"]:
                    a.add("OUG-051", evidence=mask_text(r["text"])[:100] + "   [shadowed by " + where + "]", file=f, line=ln)
                else:
                    a.add("OUG-051", evidence=mask_text(r["text"])[:100] + "   [unreachable after " + where + "]",
                          file=f, line=ln, severity="medium")
                break
    last = rules[-1]
    if last["target"] == "allow" and rule_id_kind(last) in ("none", "any") and "hash" not in last["attrs"] \
            and "serial" not in last["attrs"] and "if" not in last["attrs"]:
        a.add("OUG-059", evidence=mask_text(last["text"])[:120], file=last["file"], line=last["line"])
    if not any(r["target"] in ("block", "reject") for r in rules):
        a.add("OUG-060", evidence=str(len(rules)) + " rule(s), none block/reject")
