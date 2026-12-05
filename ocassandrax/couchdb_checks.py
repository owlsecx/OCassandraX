from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .configuration import CONFIG
from .env_configs import VmArgs, check_perms
from .ini_parser import IniEntry, IniFile, IniSet
from .knowledge import _SECRET_KEY_RE, _WEAK_CIPHER_RE, host_class, is_placeholder, mask_secret, parse_version, secret_weakness, to_bool
from .paths import Ctx, is_world_readable, mode_str
from .rules import finding

class CouchSet:
    """A CouchDB installation: ordered INI stack + vm.args + release version."""

    def __init__(self, files: List[Path], ctx: Ctx, vm: Optional[Path] = None, version: Optional[str] = None, label: str = "") -> None:
        self.paths = files
        self.ctx = ctx
        self.inis = [IniFile(p, ctx.display(p)).load() for p in files]
        self.ini = IniSet([i for i in self.inis if not i.error])
        self.vm = VmArgs(vm, ctx.display(vm)).load() if vm else None
        self.version = version
        self.label = label or (ctx.display(files[-1]) if files else "couchdb")


def couch_stack(target: Path) -> Tuple[List[Path], Optional[Path], Optional[str]]:
    """Resolve a CouchDB file or directory into (ini stack, vm.args, version)."""
    etc = target if target.is_dir() else target.parent
    if target.is_dir() and not any((etc / n).exists() for n in ("local.ini", "default.ini")) and (etc / "etc").is_dir():
        etc = etc / "etc"
    files: List[Path] = []
    for n in ("default.ini",):
        if (etc / n).is_file():
            files.append(etc / n)
    if (etc / "default.d").is_dir():
        files.extend(sorted((etc / "default.d").glob("*.ini")))
    if (etc / "local.ini").is_file():
        files.append(etc / "local.ini")
    if (etc / "local.d").is_dir():
        files.extend(sorted((etc / "local.d").glob("*.ini")))
    if target.is_file():
        rt = target.resolve()
        files = [p for p in files if p.resolve() != rt] if target.name not in ("default.ini", "local.ini") else files
        if all(p.resolve() != rt for p in files):
            files.append(target)
    vm = etc / "vm.args" if (etc / "vm.args").is_file() else None
    version = None
    for cand in (etc.parent / "releases" / "start_erl.data", etc / "start_erl.data"):
        try:
            parts = cand.read_text(encoding="utf-8", errors="replace").split()
            if len(parts) >= 2:
                version = parts[1]
                break
        except OSError:
            continue
    return files, vm, version


def _loc(e: Optional[IniEntry]) -> Tuple[str, int]:
    return (e.file, e.line) if e is not None else ("", 0)


_COUCH_AUTH_FLAGS: List[Tuple[str, str, Any, str]] = [("chttpd_auth", "users_db_public", lambda v: to_bool(v, False), "OCX-D015"),
    ("couch_httpd_auth", "users_db_public", lambda v: to_bool(v, False), "OCX-D015"), ("couchdb", "users_db_security_editable", lambda v: to_bool(v, False), "OCX-D016"),
]


_COUCH_NET_FLAGS: List[Tuple[str, str, Any, str]] = [("chttpd_auth", "allow_persistent_cookies", lambda v: to_bool(v, False), "OCX-D013"),
    ("couch_httpd_auth", "allow_persistent_cookies", lambda v: to_bool(v, False), "OCX-D013"),
    ("chttpd", "admin_only_all_dbs", lambda v: to_bool(v, True) is False, "OCX-D017"), ("log", "level", lambda v: v.strip().lower() == "debug", "OCX-D018"),
    ("replicator", "verify_ssl_certificates", lambda v: to_bool(v, True) is False, "OCX-D019"),
]


def _couch_flag_rules(ini: IniSet, table: List[Tuple[str, str, Any, str]]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    for sec, key, pred, rid in table:
        e = ini.entry(sec, key)
        if e is not None and pred(e.value):
            f.append(finding(rid, file=e.file, line=e.line, evidence="[" + sec + "] " + e.key + " = " + e.value))
    return f


def check_couch_auth(cs: CouchSet) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    ini = cs.ini
    admins = ini.section("admins")
    label = cs.label
    if not admins:
        f.append(finding("OCX-D001", file=label, evidence="no [admins] entries across " + ", ".join(Path(i.display).name for i in cs.inis) if cs.inis else "no ini files"))
    all_pbkdf2 = bool(admins)
    min_iter = 10000
    for user, e in admins.items():
        v = e.value.strip()
        if v.startswith("-pbkdf2"):
            parts = v.split(",")
            try:
                it = int(parts[-1]) if len(parts) >= 3 else None
            except ValueError:
                it = None
            if it is not None and it < min_iter:
                f.append(finding("OCX-D004", file=e.file, line=e.line, evidence="admin '" + e.key + "' PBKDF2 iterations = " + str(it)))
        elif v.startswith("-hashed-"):
            all_pbkdf2 = False
            f.append(finding("OCX-D003", file=e.file, line=e.line, evidence="admin '" + e.key + "' uses -hashed- (SHA-1)"))
        else:
            all_pbkdf2 = False
            why = secret_weakness(v, e.key)
            if why:
                f.append(finding("OCX-D005", file=e.file, line=e.line, evidence="admin '" + e.key + "' = " + mask_secret(v) + " (" + why + ")"))
            f.append(finding("OCX-D002", file=e.file, line=e.line, evidence="admin '" + e.key + "' = " + mask_secret(v)))
    if all_pbkdf2:
        f.append(finding("OCX-D029", file=label, evidence=str(len(admins)) + " admin(s) PBKDF2-hashed"))
    it_e = ini.first([("chttpd_auth", "iterations"), ("couch_httpd_auth", "iterations")])
    if it_e is not None:
        try:
            if int(it_e.value) < min_iter:
                f.append(finding("OCX-D004", file=it_e.file, line=it_e.line, evidence="[" + it_e.section + "] iterations = " + it_e.value))
        except ValueError:
            pass
    rvu = [e for e in (ini.entry("chttpd", "require_valid_user"), ini.entry("chttpd_auth", "require_valid_user"),
                       ini.entry("couch_httpd_auth", "require_valid_user")) if e is not None]
    if not any(to_bool(e.value, False) for e in rvu):
        fl, ln = _loc(rvu[0] if rvu else None)
        f.append(finding("OCX-D006", file=fl or label, line=ln, evidence="require_valid_user = " + (rvu[0].value if rvu else "(unset → false)")))
    sec = ini.first([("chttpd_auth", "secret"), ("couch_httpd_auth", "secret")])
    if sec is not None and sec.value:
        why = secret_weakness(sec.value)
        if why or len(sec.value) < int(CONFIG.get("min_secret_length", 16)):
            f.append(finding("OCX-D014", file=sec.file, line=sec.line, evidence="[" + sec.section + "] secret = " + mask_secret(sec.value) +
                             " (" + (why or "shorter than " + str(CONFIG.get("min_secret_length", 16))) + ")"))
    f.extend(_couch_flag_rules(ini, _COUCH_AUTH_FLAGS))
    return f


def _couch_bind(ini: IniSet) -> Tuple[Optional[IniEntry], str]:
    e = ini.entry("chttpd", "bind_address") or ini.entry("httpd", "bind_address")
    return e, (e.value if e is not None else "127.0.0.1")


def _couch_ssl_on(ini: IniSet) -> bool:
    if to_bool(ini.get("ssl", "enable"), False):
        return True
    d = ini.get("daemons", "httpsd")
    return bool(d and "httpsd" in d)


def check_couch_net(cs: CouchSet) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    ini = cs.ini
    for sec in ("chttpd", "httpd"):
        e = ini.entry(sec, "bind_address")
        if e is not None:
            hc = host_class(e.value)
            if hc in ("any", "public"):
                f.append(finding("OCX-D007", file=e.file, line=e.line, evidence="[" + sec + "] bind_address = " + e.value, severity="high" if hc == "public" else None))
    cors_on = any(to_bool(ini.get(s, "enable_cors"), False) for s in ("chttpd", "httpd"))
    origins = ini.entry("cors", "origins")
    if cors_on and origins is not None and "*" in [o.strip().strip("'\"") for o in origins.value.split(",")]:
        cred = to_bool(ini.get("cors", "credentials"), False)
        f.append(finding("OCX-D008", file=origins.file, line=origins.line, evidence="enable_cors = true, origins = *, credentials = " + str(bool(cred)).lower(),
                         severity="high" if cred else "medium"))
    ss = ini.first([("chttpd_auth", "same_site"), ("couch_httpd_auth", "same_site")])
    if ss is None or not ss.value.strip() or ss.value.strip().lower() == "none":
        fl, ln = _loc(ss)
        f.append(finding("OCX-D011", file=fl or cs.label, line=ln, evidence="same_site = " + (ss.value if ss is not None and ss.value else "(unset)")))
    to = ini.first([("chttpd_auth", "timeout"), ("couch_httpd_auth", "timeout")])
    if to is not None:
        try:
            if int(to.value) > int(CONFIG.get("max_session_hours", 24)) * 3600:
                f.append(finding("OCX-D012", file=to.file, line=to.line, evidence="timeout = " + to.value + " s"))
        except ValueError:
            pass
    f.extend(_couch_flag_rules(ini, _COUCH_NET_FLAGS))
    return f


def check_couch_tls(cs: CouchSet) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    ini = cs.ini
    be, bind = _couch_bind(ini)
    ssl_on = _couch_ssl_on(ini)
    if host_class(bind) not in ("loopback",) and not ssl_on:
        fl, ln = _loc(be)
        f.append(finding("OCX-D009", file=fl or cs.label, line=ln, evidence="bind_address = " + bind + ", [ssl] enable = " + (ini.get("ssl", "enable") or "(unset)")))
    if ssl_on:
        tv = ini.entry("ssl", "tls_versions")
        if tv is not None:
            bad = [x for x in re.findall(r"[A-Za-z]+v?[\d.]*", tv.value) if x.lower() in ("sslv3", "tlsv1", "tlsv1.1", "tlsv1.0")]
            if bad:
                f.append(finding("OCX-D010", file=tv.file, line=tv.line, evidence="tls_versions = " + tv.value))
        ci = ini.entry("ssl", "ciphers")
        if ci is not None:
            weak = [c for c in re.findall(r"[\w-]+", ci.value) if _WEAK_CIPHER_RE.search(c.replace("-", "_"))]
            if weak:
                f.append(finding("OCX-D010", file=ci.file, line=ci.line, evidence="ciphers: " + ", ".join(weak[:4])))
    return f


_COUCH_CVE_12635 = lambda v: v < (1, 7, 1) or ((2, 0, 0) <= v < (2, 1, 1))


def check_couch_erl(cs: CouchSet) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    ini = cs.ini
    od = ini.section("os_daemons")
    for k, e in od.items():
        f.append(finding("OCX-D020", file=e.file, line=e.line, evidence="[os_daemons] " + e.key + " = " + e.value[:60]))
    eq = ini.entry("native_query_servers", "enable_erlang_query_server")
    if eq is not None and to_bool(eq.value, False):
        f.append(finding("OCX-D021", file=eq.file, line=eq.line, evidence="enable_erlang_query_server = " + eq.value))
    erl = ini.entry("native_query_servers", "erlang")
    if erl is not None and "couch_native_process" in erl.value:
        f.append(finding("OCX-D021", file=erl.file, line=erl.line, evidence="[native_query_servers] erlang = " + erl.value[:50]))
    v = parse_version(cs.version or "")
    if v is not None:
        if _COUCH_CVE_12635(v):
            f.append(finding("OCX-D022", file=cs.label, evidence="release " + str(cs.version)))
        if v < (3, 2, 2):
            f.append(finding("OCX-D023", file=cs.label, evidence="release " + str(cs.version)))
    vm = cs.vm
    if vm is not None and not vm.error:
        if vm.cookie is None:
            f.append(finding("OCX-D031", file=vm.display, evidence="no -setcookie"))
        elif vm.cookie == "monster":
            f.append(finding("OCX-D030", file=vm.display, line=vm.cookie_line, evidence="-setcookie " + mask_secret(vm.cookie) + " (the shipped default)"))
        else:
            why = secret_weakness(vm.cookie)
            if why or len(vm.cookie) < 20:
                f.append(finding("OCX-D032", file=vm.display, line=vm.cookie_line,
                                 evidence="-setcookie " + mask_secret(vm.cookie) + " (" + (why or "shorter than 20") + ")"))
        loop = bool(vm.dist_iface and re.search(r"\{\s*127\s*,\s*0\s*,\s*0\s*,\s*1\s*\}|\{\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*,\s*1\s*\}", vm.dist_iface))
        if not loop and not vm.tls_dist:
            f.append(finding("OCX-D033", file=vm.display, evidence="inet_dist_use_interface=" + (vm.dist_iface or "(unset)") + ", proto_dist inet_tls absent"))
        if CONFIG.get("check_perms", True) and vm.cookie and is_world_readable(vm.path):
            f.append(finding("OCX-G011", file=vm.display, evidence="vm.args with Erlang cookie, mode " + mode_str(vm.path)))
    return f


def check_couch_files(cs: CouchSet) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    for ini in cs.inis:
        if ini.error:
            f.append(finding("OCX-G008", file=ini.display, evidence=ini.error))
            continue
        has_secret = any(e.section == "admins" or (_SECRET_KEY_RE.search(e.key) and e.value) for e in ini.entries)
        f.extend(check_perms(ini.path, ini.display, has_secret))
        for e in ini.dups:
            f.append(finding("OCX-G004", file=ini.display, line=e.line, evidence="[" + e.section + "] " + e.key))
        for e in ini.entries:
            if e.section != "admins" and e.section not in ("chttpd_auth", "couch_httpd_auth") and \
                    _SECRET_KEY_RE.search(e.key) and e.value and not is_placeholder(e.value) and \
                    e.key.lower() not in ("require_valid_user",):
                f.append(finding("OCX-G010", file=ini.display, line=e.line, evidence="[" + e.section + "] " + e.key + " = " + mask_secret(e.value)))
        for ln, msg in ini.warnings[:3]:
            f.append(finding("OCX-G005", file=ini.display, line=ln, evidence=msg))
    return f


def couch_summary(cs: CouchSet) -> Dict[str, Any]:
    ini = cs.ini
    _be, bind = _couch_bind(ini)
    return {"role": "CouchDB", "ini stack": " → ".join(Path(i.display).name for i in cs.inis) or "-",
        "admins": str(len(ini.section("admins"))), "bind_address": bind + ":" + (ini.get("chttpd", "port") or "5984"), "tls": "on" if _couch_ssl_on(ini) else "off",
        "require_valid_user": ini.get("chttpd", "require_valid_user") or ini.get("chttpd_auth", "require_valid_user") or "false",
        "cors": (ini.get("chttpd", "enable_cors") or ini.get("httpd", "enable_cors") or "false") + " origins=" + (ini.get("cors", "origins") or "-"),
        "erlang cookie": ("set" if cs.vm and cs.vm.cookie else "-") if cs.vm else "no vm.args", "version": cs.version or "unknown",
    }
