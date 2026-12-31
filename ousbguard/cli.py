

from __future__ import annotations
from .accepted import apply_accepted, load_accepted
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .ui import _strip_ansi






from .recognise import known_only
from .presence import denied_notes
import io
import contextlib
from .presence import path_entries, path_exists, path_is_dir, path_is_file
from .deps import Any, Dict
from . import ui
from .deps import List, Optional, Path, argparse, csv, io, json, sys
from .audit import audit_rules_text, audit_target, build_result, compute_score, dedupe, filter_min, sort_findings, worst_severity
from .audit_state import Audit
from .checks_permissions import check_policy_file_perms
from .config import CONFIG
from .constants import __version__, __website__
from .context import Ctx, read_text
from .demo import run_demo
from .export import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .render import render_result
from .rules import RULES
from .templates import HARDENED_TEMPLATES, explain_rule, harden_rules, template_text

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OUsbGuard --scan                                        audit this host (read-only)
  OUsbGuard --root /mnt/image                             audit an offline root / image
  OUsbGuard --rules /etc/usbguard/rules.conf              audit a rule file only
  OUsbGuard --daemon-conf ./usbguard-daemon.conf --rules ./rules.conf
  OUsbGuard --root /mnt/img --sarif -o ousbguard.sarif --min-severity medium --fail-on high
  OUsbGuard --list-rules --format md
  OUsbGuard --explain OUG-037
  OUsbGuard --template daemon > usbguard-daemon.conf
  OUsbGuard --template rewrite --rules rules.conf > rules.hardened.conf
  OUsbGuard --demo                                        self-test (exit 3 if a detection is missed)

  OUsbGuard … -o report.html --accept accepted.json      known exceptions stay out of the score
  OUsbGuard … --baseline old.json                        what is new, what was resolved
exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(12) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and
                        not path_exists(Path(c).expanduser())) else Path(c).expanduser()
    return p if (path_is_file(p) or path_is_dir(p)) else None

def audit_input(ctx: Ctx, rule_files: List[Path], daemon: Optional[Path], whole: bool) -> Dict[str, Any]:
    """Audit the named files, or the whole host or offline root."""
    if (rule_files or daemon) and not whole:
        # file-only mode: do not mix in host kernel / udev state
        CONFIG["check_kernel"] = False
        CONFIG["check_udev"] = False
        if daemon is None and rule_files:
            reps = [audit_rules_text(read_text(p) or "", ctx.display(p))["reports"][0] for p in rule_files]
            for rp, p in zip(reps, rule_files):
                a = Audit(ctx, {"daemon": None})
                check_policy_file_perms(a, p, "rules")
                ff = sort_findings(dedupe(rp["findings"] + a.findings))
                rp["findings"], rp["score"] = ff, compute_score(ff)
            return build_result(reps)
        else:
            rep = audit_target(ctx, daemon_conf=daemon, rule_files=rule_files or None)
            rep["findings"] = [f for f in rep["findings"] if f["rule"] not in ("OUG-086", "OUG-087")]
            rep["score"] = compute_score(rep["findings"])
            return build_result([rep])
    return build_result([audit_target(ctx, daemon_conf=daemon, rule_files=rule_files or None)],
                        str(ctx.root) if ctx.root else "")


def _show_diff(diff: Dict[str, Any], fmt: str, args: argparse.Namespace) -> int:
    """Print or save a comparison; --fail-on looks at the new findings."""
    if fmt not in DIFF_FORMATS:
        print(f"[ERROR] a comparison cannot be written as {fmt}", file=sys.stderr)
        return 1
    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(DIFF_FORMATS[fmt](diff), args.output)
    else:
        render_diff(diff)
    floor = args.fail_on or CONFIG.get("fail_on", "none")
    if floor != "none" and any(sev_at_least(f["severity"], floor) for f in diff["added"]):
        print(f"[FAIL] new finding at or above --fail-on '{floor}'", file=sys.stderr)
        return 2
    return rc


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OUsbGuard", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OUsbGuard — offline, read-only USBGuard policy & USB authorization auditor")
    parser.add_argument("--rules", metavar="FILE/DIR", action="append",
                        help="rules.conf or rules.d directory (repeatable); overrides RuleFile discovery")
    parser.add_argument("--daemon-conf", metavar="FILE", help="usbguard-daemon.conf to audit")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover artefacts & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="audit this host (or --root) end-to-end")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("--html", action="store_true", help="shortcut for --format html")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the report to a file; its ending decides the format")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission / ownership checks")
    parser.add_argument("--no-kernel", action="store_true", help="skip sysfs / modprobe / cmdline checks")
    parser.add_argument("--no-udev", action="store_true", help="skip udev / udisks2 / dconf checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask device hashes / serials")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OUG-037)")
    parser.add_argument("--template", nargs="?", const="all",
                        choices=["all", "rewrite"] + list(HARDENED_TEMPLATES),
                        help="print a hardened template ('rewrite' rewrites the --rules file)")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OUsbGuard {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        ui._NO_COLOR = True
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_kernel:
        CONFIG["check_kernel"] = False
    if args.no_udev:
        CONFIG["check_udev"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = next((k for k in EXPORTERS if k != "txt" and getattr(args, k, False)), "") or args.format or (
        by_name if by_name in EXPORTERS else "txt")
    if args.compare:
        try:
            return _show_diff(compare_reports(*map(load_report, args.compare)), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.demo:
        if fmt != "txt":
            print("[ERROR] --demo writes plain text only", file=sys.stderr)
            return 1
        if not args.output:
            return run_demo(verbose=not args.quiet)
        with contextlib.redirect_stdout(io.StringIO()) as shown_text:
            rc = run_demo(verbose=not args.quiet)
        return _emit(_strip_ansi(shown_text.getvalue()), args.output) or rc

    if args.root and not path_is_dir(Path(args.root).expanduser()):
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    if ctx.root and not any(path_is_dir(ctx.root / d) for d in ("etc", "usr", "sys")):
        print(f"[ERROR] no Linux file system under {ctx.root}, not graded", file=sys.stderr)
        return 1
    rule_files: List[Path] = []
    for c in args.rules or []:
        p = _resolve_input(ctx, c)
        if p is None:
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
        if path_is_dir(p):
            rule_files += sorted(x for x in path_entries(p) if path_is_file(x) and x.suffix == ".conf")
        else:
            rule_files.append(p)
    if args.template and args.template != "rewrite":
        return _emit(template_text(args.template), args.output)
    if args.template:
        if args.template == "rewrite":
            if not rule_files:
                print("[ERROR] --template rewrite needs --rules FILE", file=sys.stderr)
                return 1
            return _emit("".join(harden_rules(read_text(p) or "", p.name) for p in rule_files), args.output)
    daemon: Optional[Path] = None
    if args.daemon_conf:
        daemon = _resolve_input(ctx, args.daemon_conf)
        if daemon is None or not path_is_file(daemon):
            print(f"[ERROR] not found: {args.daemon_conf}", file=sys.stderr)
            return 1
    daemons = [daemon] if daemon else []

    if not (args.root or args.scan or rule_files or daemon):
        if args.rules:
            print("[ERROR] no *.conf file in " + ", ".join(args.rules), file=sys.stderr)
            return 1
        parser.print_help()
        return 0
    named = {str(p) for p in list(rule_files) + list(daemons)}
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    skipped: List[Tuple[Path, str]] = []
    rule_files = known_only(rule_files, skipped)
    daemons = known_only(daemons, skipped)
    for p, why in skipped:
        print(("[ERROR] " if str(p) in named else "[!] skipped, ") + f"not graded: {p} ({why})", file=sys.stderr)
    if not (rule_files or daemons or args.root or args.scan):
        return 1
    result = audit_input(ctx, rule_files, daemons[0] if daemons else None, bool(args.root or args.scan))
    if not result["reports"]:
        print("[ERROR] nothing to audit", file=sys.stderr)
        return 1
    if accepted:
        result = apply_accepted(result, accepted)
    result["notes"] = (result.get("notes") or []) + denied_notes()
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = dict(filter_min(result, min_sev), min_severity=min_sev)
    if args.baseline:
        try:
            return _show_diff(compare_reports(load_report(args.baseline), shown), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rc = 1 if any(str(p) in named for p, _ in skipped) else 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output) or rc
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
