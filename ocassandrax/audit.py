from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .cassandra_checks import _client_tls, _cls, check_c_audit, check_c_auth, check_c_exec, check_c_net, check_c_tls, check_jvm_env, check_scylla, check_yaml_hygiene, check_yaml_secrets, detect_flavor
from .configuration import CONFIG
from .couchdb_checks import CouchSet, check_couch_auth, check_couch_erl, check_couch_files, check_couch_net, check_couch_tls, couch_stack, couch_summary
from .cqlshrc_checks import check_cqlshrc
from .env_configs import JvmEnv, MemcachedConf, check_perms
from .ini_parser import IniFile
from .knowledge import _CASS_KEY_ALIASES, to_bool
from .memcached_checks import check_memcached, memcached_summary
from .paths import Ctx, mode_str
from .rules import finding
from .scoring import _report, _safe_run, compute_score
from .ui import stamp
from .yaml_parser import YamlDoc

_JVM_OPTION_FILES = ("cassandra-env.sh", "jvm.options", "jvm-server.options", "jvm8-server.options",
                     "jvm11-server.options", "jvm17-server.options", "scylla-jmx", "scylla-server")


def env_siblings(path: Path) -> List[Path]:
    out = []
    for n in _JVM_OPTION_FILES:
        p = path.parent / n
        if p.is_file():
            out.append(p)
    return out


def cass_summary(doc: YamlDoc, flavor: str, env: JvmEnv) -> Dict[str, Any]:
    c_on, c_opt = _client_tls(doc)
    s = doc.get("server_encryption_options")
    s = s if isinstance(s, dict) else {}
    udf, _k = doc.get_any(_CASS_KEY_ALIASES["udf"])
    out = {"role": "ScyllaDB" if flavor == "scylla" else "Apache Cassandra", "cluster": str(doc.get("cluster_name") or "-"),
        "authenticator": _cls(doc.get("authenticator")) or "AllowAllAuthenticator (default)", "authorizer": _cls(doc.get("authorizer")) or "AllowAllAuthorizer (default)",
        "cql endpoint": str(doc.get("rpc_address") or doc.get("rpc_interface") or "(hostname)") + ":" +
                        str(doc.get("native_transport_port") or 9042), "client TLS": ("optional" if c_opt else "on") if c_on else "off",
        "internode TLS": str(s.get("internode_encryption") or "none"), "UDFs": str(to_bool(udf, False)).lower(),
    }
    if flavor == "scylla":
        out["alternator"] = str(doc.get("alternator_port") or doc.get("alternator_https_port") or "off")
        out["audit"] = str(doc.get("audit") or "none")
    else:
        alo = doc.get("audit_logging_options")
        out["audit"] = str(to_bool(alo.get("enabled"), False)).lower() if isinstance(alo, dict) else "false"
        out["JMX"] = ("remote" if env.remote() else "local") if env.files else "n/a"
    return out


def audit_cassandra(path: Path, ctx: Ctx, flavor: Optional[str] = None, env_paths: Optional[List[Path]] = None) -> Dict[str, Any]:
    t0 = time.time()
    disp = ctx.display(path)
    doc = YamlDoc(path, disp).load()
    ff: List[Dict[str, Any]] = []
    if doc.error and not doc.data:
        ff.append(finding("OCX-G008", file=disp, evidence=doc.error))
        return _report(disp, str(path), "cassandra", "unknown", {}, ff, t0)
    if doc.error:
        ff.append(finding("OCX-G005", file=disp, evidence=doc.error))
    fl = flavor or detect_flavor(doc, path)
    env = JvmEnv()
    paths = list(env_paths or [])
    if CONFIG.get("follow_env", True) and fl == "cassandra":
        for p in env_siblings(path):
            if p not in paths:
                paths.append(p)
    for p in paths:
        env.add(p, ctx.display(p))
    _safe_run(ff, lambda: check_c_auth(doc, fl), disp)
    _safe_run(ff, lambda: check_c_net(doc, fl), disp)
    _safe_run(ff, lambda: check_c_tls(doc, fl, ctx), disp)
    _safe_run(ff, lambda: check_c_exec(doc, fl), disp)
    _safe_run(ff, lambda: check_c_audit(doc, fl), disp)
    if fl == "scylla":
        _safe_run(ff, lambda: check_scylla(doc), disp)
    _safe_run(ff, lambda: check_jvm_env(env, ctx, path.parent), disp)
    sec_ff, has_sec = check_yaml_secrets(doc)
    ff.extend(sec_ff)
    _safe_run(ff, lambda: check_perms(path, disp, has_sec), disp)
    _safe_run(ff, lambda: check_yaml_hygiene(doc), disp)
    ff.append(finding("OCX-G006", file=disp, evidence=fl + ", " + str(len(doc.data)) + " top-level keys, mode " +
                      mode_str(path) + ((", env: " + ", ".join(Path(x).name for x in env.files)) if env.files else "")))
    return _report(disp, str(path), fl, "ScyllaDB" if fl == "scylla" else "Apache Cassandra", cass_summary(doc, fl, env), ff, t0)


def audit_cqlshrc(path: Path, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    disp = ctx.display(path)
    ini = IniFile(path, disp).load()
    ff: List[Dict[str, Any]] = []
    summ: Dict[str, Any] = {}
    if ini.error:
        ff.append(finding("OCX-G008", file=disp, evidence=ini.error))
    else:
        r, summ = check_cqlshrc(ini)
        ff.extend(r)
        pw = ini.get("authentication", "password")
        _safe_run(ff, lambda: check_perms(path, disp, bool(pw and pw.value)), disp)
    return _report(disp, str(path), "cqlshrc", "cqlshrc", summ, ff, t0)


def audit_couchdb(target: Path, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    files, vm, version = couch_stack(target)
    cs = CouchSet(files, ctx, vm, version, ctx.display(target))
    ff: List[Dict[str, Any]] = []
    if not files:
        ff.append(finding("OCX-G008", file=cs.label, evidence="no default.ini / local.ini found"))
        return _report(cs.label, str(target), "couchdb", "CouchDB", {}, ff, t0)
    for fn in (lambda: check_couch_auth(cs), lambda: check_couch_net(cs), lambda: check_couch_tls(cs), lambda: check_couch_erl(cs), lambda: check_couch_files(cs)):
        _safe_run(ff, fn, cs.label)
    ff.append(finding("OCX-G006", file=cs.label, evidence="CouchDB " + (version or "version unknown") + ", " +
                      str(len(files)) + " ini file(s)" + (", vm.args" if vm else "")))
    return _report(cs.label, str(target), "couchdb", "CouchDB", couch_summary(cs), ff, t0)


def audit_memcached(path: Path, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    disp = ctx.display(path)
    mc = MemcachedConf(path, disp).load()
    ff: List[Dict[str, Any]] = []
    if mc.error:
        ff.append(finding("OCX-G008", file=disp, evidence=mc.error))
        return _report(disp, str(path), "memcached", "Memcached", {}, ff, t0)
    _safe_run(ff, lambda: check_memcached(mc), disp)
    _safe_run(ff, lambda: check_perms(path, disp, bool(mc.ext_value("sasl_password_file"))), disp)
    ff.append(finding("OCX-G006", file=disp, evidence="memcached " + mc.style + " style, " + str(len(mc.opts) + len(mc.flags) + len(mc.listen)) + " options"))
    return _report(disp, str(path), "memcached", "Memcached", memcached_summary(mc), ff, t0)


def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    for p in targets.get("cassandra", []):
        reports.append(audit_cassandra(p, ctx, "cassandra", targets.get("env")))
    for p in targets.get("scylla", []):
        reports.append(audit_cassandra(p, ctx, "scylla"))
    for p in targets.get("auto", []):
        reports.append(audit_cassandra(p, ctx, None))
    for p in targets.get("cqlshrc", []):
        reports.append(audit_cqlshrc(p, ctx))
    for p in targets.get("couchdb", []):
        reports.append(audit_couchdb(p, ctx))
    for p in targets.get("memcached", []):
        reports.append(audit_memcached(p, ctx))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OCassandraX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports, "overall": compute_score(allf)}
