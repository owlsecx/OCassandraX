from __future__ import annotations

from .ansi import set_no_color

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__, __website__
from .audit import audit_targets
from .configuration import CONFIG
from .demo import run_demo
from .discovery import discover, filter_min, worst_severity
from .findings import SEVERITIES, sev_at_least
from .templates import TEMPLATES, template_text
from .modules import explain_text
from .paths import Ctx
from .rendering import EXPORTERS, _md_esc, render_result
from .rules import RULES

_EPILOG = """examples:
  OCassandraX --cassandra /etc/cassandra/cassandra.yaml      Cassandra (+ cassandra-env.sh JMX)
  OCassandraX --scylla /etc/scylla/scylla.yaml               ScyllaDB incl. Alternator / REST API
  OCassandraX --couchdb /opt/couchdb/etc                     CouchDB ini stack + vm.args
  OCassandraX --memcached /etc/memcached.conf                Memcached (Debian / sysconfig / unit)
  OCassandraX --root /mnt/image                              discover & audit an offline tree
  OCassandraX --scan                                         discover configs on this host
  OCassandraX --couchdb local.ini --min-severity medium --fail-on high
  OCassandraX --list-rules --format md
  OCassandraX --explain OCX-C042
  OCassandraX --demo                                         self-test (exit 3 if a detection is missed)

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
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | CVE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]), r["cwe"], r.get("cve", ""), r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        refs = " ".join(x for x in (r["cwe"], r.get("cve", ""), r["mitre"]) if x)
        L.append(r["id"].ljust(10) + r["severity"].upper().ljust(10) + r["category"].ljust(12) + r["title"] + ("  [" + refs + "]" if refs else ""))
    L.append("")
    L.append(str(len(rules)) + " rules")
    return "\n".join(L)


def _resolve_input(ctx: Ctx, c: str, allow_dir: bool = False) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and not Path(c).expanduser().exists()) else Path(c).expanduser()
    if p.is_file() or (allow_dir and p.is_dir()):
        return p
    return None


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="OCassandraX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OCassandraX — offline Cassandra / ScyllaDB / CouchDB / Memcached configuration auditor")
    parser.add_argument("--cassandra", metavar="FILE", action="append", help="cassandra.yaml (repeatable)")
    parser.add_argument("--scylla", metavar="FILE", action="append", help="scylla.yaml (repeatable)")
    parser.add_argument("--couchdb", metavar="FILE|DIR", action="append", help="CouchDB local.ini or etc/ directory (repeatable)")
    parser.add_argument("--memcached", metavar="FILE", action="append", help="memcached.conf / sysconfig / systemd unit (repeatable)")
    parser.add_argument("--cqlshrc", metavar="FILE", action="append", help="cqlshrc file (repeatable)")
    parser.add_argument("--env", metavar="FILE", action="append", help="extra cassandra-env.sh / jvm*.options for JMX checks (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR", help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover configs on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5], help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file-permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OCX-C042)")
    parser.add_argument("--template", nargs="?", const="all", metavar="NAME", choices=list(TEMPLATES) + ["all"], help="print a hardened template "
                        "(" + ", ".join(list(TEMPLATES) + ["all"]) + ")")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"OCassandraX {__version__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_pass"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_text(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    groups: Dict[str, List[Path]] = {"cassandra": [], "scylla": [], "couchdb": [], "memcached": [], "cqlshrc": [], "env": []}
    for key, vals in (("cassandra", args.cassandra), ("scylla", args.scylla), ("couchdb", args.couchdb),
                      ("memcached", args.memcached), ("cqlshrc", args.cqlshrc), ("env", args.env)):
        for c in vals or []:
            p = _resolve_input(ctx, c, allow_dir=(key == "couchdb"))
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            groups[key].append(p)
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        known = {str(p.resolve()) for g in groups.values() for p in g}
        for k, v in found.items():
            for p in v:
                if str(p.resolve()) not in known:
                    groups[k].append(p)
        if not any(found.values()):
            print(f"[!] no Cassandra / Scylla / CouchDB / Memcached configs discovered under {base}", file=sys.stderr)
    if not any(v for k, v in groups.items() if k != "env"):
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(groups, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
