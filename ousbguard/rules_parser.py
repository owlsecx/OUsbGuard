

from __future__ import annotations
from .deps import Any, Dict, List, Tuple
from .knowledge import RULE_ATTRS, RULE_TARGETS, SET_OPS, _ID_RE

# ═══════════════════════════════════════════════════════════════
# USBGUARD RULE-LANGUAGE PARSER
# ═══════════════════════════════════════════════════════════════

class RuleParseError(Exception):
    pass

def tokenize_rule(text: str) -> List[str]:
    """Split a USBGuard rule into tokens: words, "strings", {, }, and condition( … ) groups."""
    toks: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "#":
            break
        if ch in "{}":
            toks.append(ch)
            i += 1
            continue
        if ch == '"':
            j = i + 1
            buf = []
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                raise RuleParseError("unterminated string starting at column " + str(i + 1))
            toks.append('"' + "".join(buf) + '"')
            i = j + 1
            continue
        j = i
        depth = 0
        while j < n:
            c = text[j]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth < 0:
                    raise RuleParseError("unbalanced ')' at column " + str(j + 1))
            elif depth == 0 and (c.isspace() or c in '{}"'):
                break
            j += 1
        if depth > 0:
            raise RuleParseError("unbalanced '(' in condition")
        toks.append(text[i:j])
        i = j
    return toks

def _unq(t: str) -> str:
    if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
        return t[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return t

def parse_rule(text: str, file: str = "", line: int = 0) -> Dict[str, Any]:
    """Parse one rule line into {target, id, attrs{name:{op,values}}, text, file, line}."""
    toks = tokenize_rule(text)
    if not toks:
        raise RuleParseError("empty rule")
    target = toks[0]
    if target not in RULE_TARGETS:
        raise RuleParseError("unknown target '" + target + "' (expected allow/block/reject/match)")
    rule: Dict[str, Any] = {"target": target, "id": None, "attrs": {}, "text": text.strip(),
                            "file": file, "line": line, "unknown": []}
    i = 1
    if i < len(toks) and _ID_RE.match(toks[i]):
        rule["id"] = toks[i].lower()
        i += 1
    elif i < len(toks) and ":" in toks[i] and toks[i] not in RULE_ATTRS and not toks[i].startswith('"'):
        rule["bad_id"] = toks[i]
        i += 1
    while i < len(toks):
        name = toks[i]
        i += 1
        if name not in RULE_ATTRS:
            rule["unknown"].append(name)
            # skip a following value / set so parsing can continue
            if i < len(toks) and toks[i] == "{":
                while i < len(toks) and toks[i] != "}":
                    i += 1
                i += 1
            elif i < len(toks) and toks[i] not in RULE_ATTRS:
                i += 1
            continue
        if name in rule["attrs"]:
            raise RuleParseError("attribute '" + name + "' specified twice")
        if i >= len(toks):
            raise RuleParseError("attribute '" + name + "' has no value")
        op = "equals"
        if toks[i] in SET_OPS:
            op = toks[i]
            i += 1
            if i >= len(toks) or toks[i] != "{":
                raise RuleParseError("operator '" + op + "' must be followed by { … }")
        values: List[str] = []
        if toks[i] == "{":
            i += 1
            while i < len(toks) and toks[i] != "}":
                values.append(_unq(toks[i]))
                i += 1
            if i >= len(toks):
                raise RuleParseError("unterminated '{' for attribute '" + name + "'")
            i += 1
            if not values:
                raise RuleParseError("empty set for attribute '" + name + "'")
            if op == "equals" and len(values) > 1 and name != "if":
                op = "equals"
        else:
            values.append(_unq(toks[i]))
            i += 1
            if op == "equals":
                op = "single"
        rule["attrs"][name] = {"op": op, "values": values}
    if "id" in rule["attrs"] and rule["id"] is None:
        vals = rule["attrs"]["id"]["values"]
        if len(vals) == 1:
            rule["id"] = vals[0].lower()
    return rule

def rule_ifaces(rule: Dict[str, Any]) -> List[str]:
    a = rule["attrs"].get("with-interface")
    return [v.lower() for v in a["values"]] if a else []

def rule_has(rule: Dict[str, Any], name: str) -> bool:
    return name in rule["attrs"]

def rule_id_kind(rule: Dict[str, Any]) -> str:
    """none | any | vendor | product | specific"""
    rid = rule.get("id")
    if not rid:
        return "none"
    v, _, p = rid.partition(":")
    if v == "*" and p == "*":
        return "any"
    if p == "*":
        return "vendor"
    if v == "*":
        return "product"
    return "specific"

def rule_signature(rule: Dict[str, Any]) -> str:
    parts = [rule["target"], rule.get("id") or "-"]
    for k in sorted(rule["attrs"]):
        if k in ("label",):
            continue
        a = rule["attrs"][k]
        vals = a["values"] if a["op"] == "equals-ordered" else sorted(a["values"])
        parts.append(k + ":" + a["op"] + ":" + "|".join(vals))
    return " ".join(parts)

def _glob_cover(a: str, b: str) -> bool:
    """Does pattern a (with * fields) cover value/pattern b?"""
    pa, pb = a.lower().split(":"), b.lower().split(":")
    if len(pa) != len(pb):
        return False
    return all(x == "*" or x == y for x, y in zip(pa, pb))

def _attr_cover(name: str, a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    """Constraint a (earlier rule) is at least as permissive as constraint b (later rule)."""
    av, bv = a["values"], b["values"]
    if name == "with-interface":
        if a["op"] in ("one-of",) and b["op"] in ("single", "equals", "all-of", "one-of", "equals-ordered"):
            # a matches if any iface in device ∈ av; b requires ifaces ⊆ … — cover if every b pattern is covered
            return all(any(_glob_cover(x, y) for x in av) for y in bv)
        if a["op"] in ("single", "equals", "all-of") and b["op"] == a["op"]:
            return len(av) == len(bv) and all(any(_glob_cover(x, y) for x in av) for y in bv)
        return a["op"] == b["op"] and sorted(av) == sorted(bv)
    if a["op"] == "one-of" and b["op"] in ("single", "one-of"):
        return set(bv) <= set(av)
    return a["op"] == b["op"] and sorted(av) == sorted(bv)

def rule_covers(a: Dict[str, Any], b: Dict[str, Any]) -> bool:
    """True if every device matched by rule b is also matched by earlier rule a."""
    if "if" in a["attrs"] or "if" in b["attrs"]:
        return False
    if a.get("id") and a["id"] != "*:*":
        if not b.get("id") or not _glob_cover(a["id"], b["id"]):
            return False
    for name, ac in a["attrs"].items():
        if name in ("label", "id"):
            continue
        bc = b["attrs"].get(name)
        if bc is None or not _attr_cover(name, ac, bc):
            return False
    return True

def parse_rules_text(text: str, file: str) -> Tuple[List[Dict[str, Any]], List[Tuple[int, str, str]]]:
    """Parse a rules.conf body. Returns (rules, errors[(line, text, msg)]). Handles '\\' continuations."""
    rules: List[Dict[str, Any]] = []
    errors: List[Tuple[int, str, str]] = []
    buf, start = "", 0
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf:
            start = no
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        cur, buf = buf.strip(), ""
        if not cur or cur.startswith("#"):
            continue
        try:
            rules.append(parse_rule(cur, file, start))
        except RuleParseError as e:
            errors.append((start, cur, str(e)))
    return rules, errors
