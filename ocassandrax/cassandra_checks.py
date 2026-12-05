from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .configuration import CONFIG
from .env_configs import JvmEnv, _doc_secrets, _typo_checks
from .knowledge import CASS_KEYS, _CASS_KEY_ALIASES, _LEGACY_PROTOCOLS, _WEAK_CIPHER_RE, host_class, in_tmp, is_placeholder, mask_secret, parse_duration_s, secret_weakness, to_bool
from .paths import Ctx, is_group_readable, is_world_readable, mode_str
from .rules import finding
from .yaml_parser import YamlDoc

def _cls(v: Any) -> str:
    if isinstance(v, dict):
        v = v.get("class_name") or ""
    if v is None:
        return ""
    return str(v).strip().strip("\"'").rsplit(".", 1)[-1]


def detect_flavor(doc: YamlDoc, path: Path) -> str:
    n = path.name.lower()
    if "scylla" in n:
        return "scylla"
    if "cassandra" in n:
        return "cassandra"
    if any(doc.has(k) for k in ("alternator_port", "alternator_https_port", "api_address", "developer_mode", "experimental_features", "prometheus_address")):
        return "scylla"
    return "cassandra"


def _authn_line(doc: YamlDoc) -> int:
    return doc.line("authenticator") or doc.line("authenticator.class_name")


def check_c_auth(doc: YamlDoc, flavor: str) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    d = doc.display
    authn = _cls(doc.get("authenticator"))
    authz = _cls(doc.get("authorizer"))
    auth_on = False
    if not authn:
        f.append(finding("OCX-C001", file=d, evidence="authenticator not set → default AllowAllAuthenticator"))
    elif authn == "AllowAllAuthenticator":
        f.append(finding("OCX-C001", file=d, line=_authn_line(doc), evidence="authenticator: " + authn))
    elif authn == "TransitionalAuthenticator":
        f.append(finding("OCX-C002", file=d, line=_authn_line(doc), evidence="authenticator: " + authn))
    else:
        auth_on = True
    if not authz or authz == "AllowAllAuthorizer":
        f.append(finding("OCX-C003", file=d, line=doc.line("authorizer"), evidence="authorizer: " + (authz or "(unset → AllowAllAuthorizer)")))
    elif authz == "TransitionalAuthorizer":
        f.append(finding("OCX-C004", file=d, line=doc.line("authorizer"), evidence="authorizer: " + authz))
    if auth_on:
        for key in ("roles_validity", "permissions_validity", "credentials_validity", "roles_validity_in_ms", "permissions_validity_in_ms", "credentials_validity_in_ms"):
            if doc.has(key):
                secs = parse_duration_s(doc.get(key))
                if secs is not None and secs > 3600:
                    f.append(finding("OCX-C006", file=d, line=doc.line(key), evidence=key + ": " + str(doc.get(key))))
        if authz == "CassandraAuthorizer":
            f.append(finding("OCX-C009", file=d, evidence=authn + " + " + authz))
    return f


def _client_tls(doc: YamlDoc) -> Tuple[bool, bool]:
    c = doc.get("client_encryption_options")
    if not isinstance(c, dict):
        return False, False
    return bool(to_bool(c.get("enabled"), False)), bool(to_bool(c.get("optional"), False))


def check_c_net(doc: YamlDoc, flavor: str) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    d = doc.display
    tls_on, tls_opt = _client_tls(doc)
    port = str(doc.get("native_transport_port") or "9042")
    rpc = doc.get("rpc_address")
    rpc_iface = doc.get("rpc_interface")
    bc = host_class(rpc)
    if bc == "any":
        f.append(finding("OCX-C010", file=d, line=doc.line("rpc_address"), evidence="rpc_address: " + str(rpc)))
    brpc = doc.get("broadcast_rpc_address")
    for key, val in (("rpc_address", rpc), ("broadcast_rpc_address", brpc)):
        if host_class(val) == "public":
            f.append(finding("OCX-C013", file=d, line=doc.line(key), evidence=key + ": " + str(val)))
    exposed = bc in ("any", "private", "public", "hostname") or bool(rpc_iface)
    if exposed and (not tls_on or tls_opt):
        f.append(finding("OCX-C012", file=d, line=doc.line("rpc_address") or doc.line("rpc_interface"),
                         evidence="CQL " + str(rpc or rpc_iface) + ":" + port + " — client TLS " + ("optional" if tls_on else "disabled")))
    la = doc.get("listen_address")
    if host_class(la) == "any":
        f.append(finding("OCX-C011", file=d, line=doc.line("listen_address"), evidence="listen_address: " + str(la)))
    if to_bool(doc.get("start_rpc"), False):
        f.append(finding("OCX-C014", file=d, line=doc.line("start_rpc"), evidence="start_rpc: true (port " + str(doc.get("rpc_port") or 9160) + ")"))
    return f


def _as_list(v: Any) -> List[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x) for x in v if x is not None]
    return [x.strip() for x in str(v).split(",") if x.strip()]


def _tls_param_checks(doc: YamlDoc, block: str, opts: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    d = doc.display
    protos = _as_list(opts.get("accepted_protocols")) + _as_list(opts.get("protocol"))
    bad = [p for p in protos if p.strip().upper() in _LEGACY_PROTOCOLS]
    if bad:
        ln = doc.line(block + ".accepted_protocols") or doc.line(block + ".protocol")
        f.append(finding("OCX-C026", file=d, line=ln, evidence=block + ": " + ", ".join(bad)))
    weak = [c for c in _as_list(opts.get("cipher_suites")) if _WEAK_CIPHER_RE.search(c)]
    if weak:
        f.append(finding("OCX-C027", file=d, line=doc.line(block + ".cipher_suites"), evidence=block + ": " + ", ".join(weak[:4]) + (" …" if len(weak) > 4 else "")))
    for k in ("keystore_password", "truststore_password", "key_password"):
        v = opts.get(k)
        if v in (None, "") or is_placeholder(v):
            continue
        why = secret_weakness(str(v))
        if why:
            f.append(finding("OCX-C028", file=d, line=doc.line(block + "." + k), evidence=block + "." + k + " = " + mask_secret(v) + " (" + why + ")"))
    return f


def check_c_tls(doc: YamlDoc, flavor: str, ctx: Ctx) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    d = doc.display
    c = doc.get("client_encryption_options")
    c = c if isinstance(c, dict) else {}
    s = doc.get("server_encryption_options")
    s = s if isinstance(s, dict) else {}
    c_on = bool(to_bool(c.get("enabled"), False))
    c_opt = bool(to_bool(c.get("optional"), False))
    if not c_on:
        f.append(finding("OCX-C020", file=d, line=doc.line("client_encryption_options.enabled") or doc.line("client_encryption_options"),
                         evidence="client_encryption_options.enabled: " + str(c.get("enabled", "(unset → false)"))))
    elif c_opt:
        f.append(finding("OCX-C021", file=d, line=doc.line("client_encryption_options.optional"), evidence="client_encryption_options.optional: true"))
    if c_on and str(c.get("require_client_auth", "false")).strip().lower() in ("false", "no", ""):
        f.append(finding("OCX-C022", file=d, line=doc.line("client_encryption_options.require_client_auth"),
                         evidence="client require_client_auth: " + str(c.get("require_client_auth", "(unset)"))))
    ie = str(s.get("internode_encryption") or "none").strip().lower()
    if ie == "none":
        f.append(finding("OCX-C023", file=d, line=doc.line("server_encryption_options.internode_encryption") or doc.line("server_encryption_options"),
                         evidence="internode_encryption: " + str(s.get("internode_encryption", "(unset → none)"))))
    else:
        if ie in ("dc", "rack"):
            f.append(finding("OCX-C024", file=d, line=doc.line("server_encryption_options.internode_encryption"), evidence="internode_encryption: " + ie))
        if not to_bool(s.get("require_client_auth"), False):
            f.append(finding("OCX-C025", file=d, line=doc.line("server_encryption_options.require_client_auth"),
                             evidence="server require_client_auth: " + str(s.get("require_client_auth", "(unset)"))))
        if to_bool(s.get("optional"), False):
            f.append(finding("OCX-C030", file=d, line=doc.line("server_encryption_options.optional"), evidence="server_encryption_options.optional: true"))
        if not to_bool(s.get("require_endpoint_verification"), False):
            f.append(finding("OCX-C029", file=d, line=doc.line("server_encryption_options.require_endpoint_verification"),
                             evidence="require_endpoint_verification: " + str(s.get("require_endpoint_verification", "(unset → false)"))))
    if c_on or c:
        f.extend(_tls_param_checks(doc, "client_encryption_options", c))
    if ie != "none" or s:
        f.extend(_tls_param_checks(doc, "server_encryption_options", s))
    # private key files (Scylla PEM keyfile / Cassandra PEM)
    for block, opts in (("client_encryption_options", c), ("server_encryption_options", s)):
        for k in ("keyfile", "keystore", "private_key"):
            v = opts.get(k)
            if v and isinstance(v, str) and not is_placeholder(v) and CONFIG.get("check_perms", True):
                p = ctx.real(v, doc.path.parent)
                if p.is_file() and is_world_readable(p):
                    f.append(finding("OCX-G011", file=d, line=doc.line(block + "." + k), evidence=block + "." + k + " " + v + " mode " + mode_str(p),
                                     title="Private key / keystore readable by all users"))
    if c_on and not c_opt and ie == "all":
        f.append(finding("OCX-C019", file=d, evidence="client TLS mandatory, internode_encryption: all"))
    return f


def check_c_exec(doc: YamlDoc, flavor: str) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    d = doc.display
    udf, k_udf = doc.get_any(_CASS_KEY_ALIASES["udf"])
    scr, k_scr = doc.get_any(_CASS_KEY_ALIASES["scripted"])
    thr, k_thr = doc.get_any(_CASS_KEY_ALIASES["threads"])
    udf_b = bool(to_bool(udf, False))
    scr_b = bool(to_bool(scr, False))
    thr_b = to_bool(thr, True)
    if udf_b:
        f.append(finding("OCX-C040", file=d, line=doc.line(k_udf), evidence=k_udf + ": " + str(udf)))
    if scr_b:
        f.append(finding("OCX-C041", file=d, line=doc.line(k_scr), evidence=k_scr + ": " + str(scr)))
    if (udf_b or scr_b) and thr_b is False:
        f.append(finding("OCX-C042", file=d, line=doc.line(k_thr), evidence=k_thr + ": " + str(thr) + " with " + (k_scr if scr_b else k_udf) + ": true"))
    for k in ("allow_insecure_udfs", "allow_extra_insecure_udfs"):
        if to_bool(doc.get(k), False):
            f.append(finding("OCX-C043", file=d, line=doc.line(k), evidence=k + ": true"))
    return f


def check_c_audit(doc: YamlDoc, flavor: str) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    d = doc.display
    if flavor == "scylla":
        a = str(doc.get("audit") or "none").strip().lower()
        if a in ("none", "false", ""):
            f.append(finding("OCX-C050", file=d, line=doc.line("audit"), evidence="audit: " + str(doc.get("audit", "(unset → none)"))))
        else:
            cats = [x.upper() for x in _as_list(doc.get("audit_categories"))]
            if cats and not ("AUTH" in cats and "DCL" in cats):
                f.append(finding("OCX-C051", file=d, line=doc.line("audit_categories"), evidence="audit_categories: " + ",".join(cats)))
    else:
        alo = doc.get("audit_logging_options")
        alo = alo if isinstance(alo, dict) else {}
        if not to_bool(alo.get("enabled"), False):
            f.append(finding("OCX-C050", file=d, line=doc.line("audit_logging_options.enabled") or doc.line("audit_logging_options"),
                             evidence="audit_logging_options.enabled: " + str(alo.get("enabled", "(unset → false)"))))
        else:
            exc = [x.upper() for x in _as_list(alo.get("excluded_categories"))]
            inc = [x.upper() for x in _as_list(alo.get("included_categories"))]
            if any(x in exc for x in ("AUTH", "DCL")) or (inc and not ("AUTH" in inc and "DCL" in inc)):
                f.append(finding("OCX-C051", file=d, line=doc.line("audit_logging_options.excluded_categories") or doc.line("audit_logging_options.included_categories"),
                                 evidence="included=" + (",".join(inc) or "*") + " excluded=" + (",".join(exc) or "-")))
            ad = alo.get("audit_logs_dir")
            if ad and in_tmp(ad):
                f.append(finding("OCX-C053", file=d, line=doc.line("audit_logging_options.audit_logs_dir"), evidence="audit_logs_dir: " + str(ad)))
    if to_bool(doc.get("cdc_enabled"), False):
        f.append(finding("OCX-C052", file=d, line=doc.line("cdc_enabled"),
                         evidence="cdc_enabled: true → " + str(doc.get("cdc_raw_directory") or "$CASSANDRA_HOME/data/cdc_raw")))
    dirs: List[Tuple[str, Any]] = []
    for k in ("commitlog_directory", "saved_caches_directory", "hints_directory", "cdc_raw_directory", "workdir", "data_file_directories"):
        v = doc.get(k)
        for item in (v if isinstance(v, list) else [v]):
            if item:
                dirs.append((k, item))
    fql = doc.get("full_query_logging_options")
    if isinstance(fql, dict) and fql.get("log_dir"):
        dirs.append(("full_query_logging_options.log_dir", fql.get("log_dir")))
    for k, v in dirs:
        if in_tmp(v):
            f.append(finding("OCX-C053", file=d, line=doc.line(k.split("[")[0]), evidence=k + ": " + str(v)))
    return f


def check_scylla(doc: YamlDoc) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    d = doc.display
    ap = doc.get("alternator_port")
    aps = doc.get("alternator_https_port")
    enforce = bool(to_bool(doc.get("alternator_enforce_authorization"), False))
    aaddr = doc.get("alternator_address")
    if (ap or aps) and not enforce:
        f.append(finding("OCX-S010", file=d, line=doc.line("alternator_enforce_authorization") or doc.line("alternator_port") or doc.line("alternator_https_port"),
                         evidence="alternator_port=" + str(ap or "-") + " https=" + str(aps or "-") +
                         " enforce_authorization=" + str(doc.get("alternator_enforce_authorization", "(unset → false)"))))
    if ap and host_class(aaddr) != "loopback":
        f.append(finding("OCX-S011", file=d, line=doc.line("alternator_port"), evidence="alternator_port: " + str(ap) + " on " + str(aaddr or "0.0.0.0 (default)")))
    api = doc.get("api_address")
    if api is not None and host_class(api) not in ("loopback", "unset"):
        f.append(finding("OCX-S012", file=d, line=doc.line("api_address"), evidence="api_address: " + str(api) + ":" + str(doc.get("api_port") or 10000)))
    pa = doc.get("prometheus_address")
    if host_class(pa) in ("any", "unset"):
        f.append(finding("OCX-S013", file=d, line=doc.line("prometheus_address"), evidence="prometheus_address: " + str(pa if pa is not None else "(unset → 0.0.0.0)")))
    if to_bool(doc.get("developer_mode"), False):
        f.append(finding("OCX-S014", file=d, line=doc.line("developer_mode"), evidence="developer_mode: true"))
    feats = [x.lower() for x in _as_list(doc.get("experimental_features"))]
    if "udf" in feats and to_bool(doc.get("enable_user_defined_functions"), False):
        f.append(finding("OCX-S017", file=d, line=doc.line("experimental_features"), evidence="experimental_features includes udf + enable_user_defined_functions"))
    return f


def check_yaml_secrets(doc: YamlDoc) -> Tuple[List[Dict[str, Any]], bool]:
    f: List[Dict[str, Any]] = []
    secrets = _doc_secrets(doc)
    for path, val, ln in secrets:
        if secret_weakness(str(val)) and re.search(r"(keystore|truststore|key)_password$", path):
            continue    # already reported as OCX-C028
        f.append(finding("OCX-G010", file=doc.display, line=ln, evidence=path + " = " + mask_secret(val)))
    return f, bool(secrets)


def check_yaml_hygiene(doc: YamlDoc) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    for kp, ln in doc.dups:
        f.append(finding("OCX-G004", file=doc.display, line=ln, evidence=kp))
    top = [(k, doc.line(k)) for k in doc.data.keys()]
    f.extend(_typo_checks(top, CASS_KEYS, doc.display))
    for ln, msg in doc.warnings[:5]:
        f.append(finding("OCX-G005", file=doc.display, line=ln, evidence=msg))
    return f


def check_jvm_env(env: JvmEnv, ctx: Ctx, base: Path) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    if not env.files:
        return f
    rem = env.remote()
    if not rem:
        f.append(finding("OCX-C068", file=env.files[0], evidence="LOCAL_JMX=yes / default"))
        return f
    rd, rn = rem
    auth = env.flag("com.sun.management.jmxremote.authenticate")
    ssl_f = env.flag("com.sun.management.jmxremote.ssl")
    port = env.jmx_port or "7199"
    if auth and auth[0].lower() == "false":
        f.append(finding("OCX-C060", file=auth[1], line=auth[2], evidence="LOCAL_JMX=no (" + rd + ":" + str(rn) + ") + jmxremote.authenticate=false, port " + port))
    if (ssl_f and ssl_f[0].lower() == "false") or not ssl_f:
        loc = ssl_f if ssl_f else (rd, rd, rn)
        f.append(finding("OCX-C061", file=loc[1], line=loc[2], evidence="jmxremote.ssl=" + (ssl_f[0] if ssl_f else "(unset)") + " with LOCAL_JMX=no"))
    pw = env.flag("com.sun.management.jmxremote.password.file")
    if pw and CONFIG.get("check_perms", True):
        p = ctx.real(pw[0], base)
        if p.is_file() and (is_world_readable(p) or is_group_readable(p)):
            f.append(finding("OCX-C062", file=pw[1], line=pw[2], evidence=pw[0] + " mode " + mode_str(p)))
    return f
