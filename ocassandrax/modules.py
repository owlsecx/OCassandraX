from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __author__, __version__, __website__
from .ansi import C, color
from .audit import audit_targets
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo import run_demo
from .discovery import discover, filter_min
from .findings import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .templates import TEMPLATES
from .paths import Ctx
from .rendering import render_result, top_actions
from .rules import RULES
from .save import _safe_name, offer_clipboard, offer_export, offer_save
from .ui import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn, wrap_print

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p


def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)


_AUDIT_MODULES: Dict[str, Tuple[str, str, str, bool]] = {"cassandra": ("Audit Apache Cassandra (cassandra.yaml)", "Path to cassandra.yaml",
                  "cassandra-env.sh and jvm*-server.options next to the YAML are picked up automatically (JMX).", False),
    "scylla":    ("Audit ScyllaDB (scylla.yaml)", "Path to scylla.yaml",
                  "Covers CQL auth/TLS plus Alternator, REST API, Prometheus and developer / experimental modes.", False),
    "couchdb":   ("Audit Apache CouchDB", "Path to local.ini or CouchDB etc/ dir",
                  "default.ini, default.d, local.ini, local.d and vm.args are merged like CouchDB does.", True),
    "memcached": ("Audit Memcached", "Path to memcached config", "/etc/memcached.conf (Debian), /etc/sysconfig/memcached (RHEL) or a memcached.service unit.", False),
    "cqlshrc":   ("Audit a cqlshrc", "Path to cqlshrc", "Usually ~/.cassandra/cqlshrc — checks default superuser and plaintext passwords.", False),
}


def _audit_module(kind: str) -> Any:
    title, prompt, tip, allow_dir = _AUDIT_MODULES[kind]

    def run() -> None:
        print_header(title)
        hint(tip)
        p = _ask_path(prompt, allow_dir=allow_dir)
        if p:
            _run_and_show({kind: [p]}, Ctx(None), _safe_name(str(p)))
    return run


def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering Cassandra / Scylla / CouchDB / Memcached configs under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No supported configuration found under " + str(base))
        return
    for k, v in found.items():
        for f in v:
            ok(k.ljust(10) + " " + ctx.display(f))
    _run_and_show(found, ctx, label)


def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))


def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc, /opt, /srv, /usr/local/etc, home directories ... Read-only.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")


def explain_text(rid: str) -> Optional[str]:
    key = rid.strip().upper()
    if not key.startswith("OCX-"):
        key = "OCX-" + key
    r = RULES.get(key)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"], "severity : " + r["severity"], "category : " + CATEGORIES.get(r["category"], r["category"]),
         "CWE      : " + (r["cwe"] or "-"), "CVE      : " + (r.get("cve") or "-"), "ATT&CK   : " + (r["mitre"] or "-"), "",
         "why      : " + r["description"], "", "fix      : " + r["remediation"]]
    return "\n".join(L)


def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OCX-C042 or D030)")
    txt = explain_text(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    for i, ln in enumerate(txt.split("\n")):
        if i == 0:
            print("  " + color(ln, C.BOLD + C.CYAN))
        elif ln:
            wrap_print(ln, indent=2, clr=C.WHITE)
        else:
            print()


def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["category"], r["title"], r["cwe"] + ((" " + r["cve"]) if r.get("cve") else ""), r["mitre"]])
    table(["ID", "Severity", "Cat", "Title", "CWE / CVE", "ATT&CK"], rows, max_col=52)
    print()
    info(str(len(RULES)) + " rules.")


def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))


def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    keys = list(TEMPLATES)
    opts = {str(i): TEMPLATES[k][0] + "  (" + k + ")" for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    fname, body = TEMPLATES[keys[int(ch) - 1]]
    print(color(body, C.GREEN))
    offer_save(body, fname + ".hardened")
    offer_clipboard(body)


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<20} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_pass" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 10000000:
                        raise ValueError("value must be 1–10000000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OCassandraX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : GPL-3.0")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print("  │ repeats of one rule have diminishing penalty; any critical caps the grade at E")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Covers Apache Cassandra, ScyllaDB, Apache CouchDB and Memcached configurations.")
    hint("Audit only systems you own or are authorised to assess.")
