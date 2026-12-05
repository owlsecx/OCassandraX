from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .audit import audit_targets
from .configuration import CONFIG
from .templates import TEMPLATES
from .paths import Ctx
from .rendering import EXPORTERS, render_result
from .rules import RULES
from .ui import err, info, ok, print_header, section

_LEAK_MARKERS = ("S3cr3tTrustLeakMarker", "CouchReplLeakMarker99", "Pl41nAdm1nLeak")


_DEMO_CASS = """# OCassandraX demo — deliberately insecure cassandra.yaml
cluster_name: 'Demo Cluster'
authenticator: AllowAllAuthenticator
authorizer: AllowAllAuthorizer
role_manager: CassandraRoleManager
seed_provider:
  - class_name: org.apache.cassandra.locator.SimpleSeedProvider
    parameters:
      - seeds: "52.14.20.10:7000"
listen_address: 0.0.0.0
rpc_address: 0.0.0.0
broadcast_rpc_address: 52.14.20.10
native_transport_port: 9042
start_rpc: true
client_encryption_options:
  enabled: false
  optional: true
  keystore: conf/.keystore
  keystore_password: cassandra
server_encryption_options:
  internode_encryption: none
  keystore: conf/.keystore
  keystore_password: cassandra
  truststore: conf/.truststore
  truststore_password: S3cr3tTrustLeakMarker
  protocol: TLSv1
  cipher_suites: [TLS_RSA_WITH_RC4_128_SHA, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]
enable_user_defined_functions: true
enable_scripted_user_defined_functions: true
enable_user_defined_functions_threads: false
allow_insecure_udfs: true
cdc_enabled: true
cdc_raw_directory: /tmp/cdc_raw
commitlog_directory: /tmp/commitlog
audit_logging_options:
  enabled: false
authentcator: PasswordAuthenticator   # typo — silently ignored
rpc_address: 0.0.0.0
"""


_DEMO_ENV = """# OCassandraX demo — insecure cassandra-env.sh (JMX section)
if [ "x$LOCAL_JMX" = "x" ]; then
    LOCAL_JMX=no
fi
JMX_PORT="7199"
if [ "$LOCAL_JMX" = "yes" ]; then
  JVM_OPTS="$JVM_OPTS -Dcassandra.jmx.local.port=$JMX_PORT"
else
  JVM_OPTS="$JVM_OPTS -Dcom.sun.management.jmxremote.port=$JMX_PORT"
  JVM_OPTS="$JVM_OPTS -Dcom.sun.management.jmxremote.authenticate=false"
  JVM_OPTS="$JVM_OPTS -Dcom.sun.management.jmxremote.ssl=false"
  JVM_OPTS="$JVM_OPTS -Dcom.sun.management.jmxremote.password.file={d}/jmxremote.password"
fi
"""


_DEMO_CQLSHRC = """; OCassandraX demo — insecure cqlshrc
[authentication]
username = cassandra
password = cassandra
[connection]
hostname = 10.0.0.5
port = 9042
ssl = false
[ssl]
validate = false
"""


_DEMO_SCYLLA = """# OCassandraX demo — insecure scylla.yaml
cluster_name: 'demo'
authenticator: com.scylladb.auth.TransitionalAuthenticator
authorizer: AllowAllAuthorizer
listen_address: 10.0.0.7
rpc_address: 10.0.0.7
api_address: 0.0.0.0
api_port: 10000
prometheus_address: 0.0.0.0
alternator_port: 8000
alternator_address: 0.0.0.0
developer_mode: true
experimental_features: [udf, alternator-streams]
enable_user_defined_functions: true
client_encryption_options:
  enabled: false
server_encryption_options:
  internode_encryption: dc
"""


_DEMO_COUCH_DEFAULT = """; OCassandraX demo — insecure CouchDB default.ini
[couchdb]
users_db_security_editable = true
[chttpd]
port = 5984
bind_address = 0.0.0.0
enable_cors = true
require_valid_user = false
admin_only_all_dbs = false
[cors]
origins = *
credentials = true
[chttpd_auth]
secret = relax
timeout = 604800
allow_persistent_cookies = true
iterations = 10
users_db_public = true
[admins]
[log]
level = debug
[replicator]
verify_ssl_certificates = false
auth_password = CouchReplLeakMarker99
[os_daemons]
evil = /usr/bin/python3 /tmp/backdoor.py
[native_query_servers]
enable_erlang_query_server = true
"""


_DEMO_COUCH_LOCAL = """; OCassandraX demo — insecure CouchDB local.ini
[admins]
admin = relax
ops = Pl41nAdm1nLeak
legacy = -hashed-6d1a6b5c0e3f2a1b4c5d6e7f8a9b0c1d2e3f4a5b,1a2b3c4d5e6f
batch = -pbkdf2-0123456789abcdef0123456789abcdef01234567,5a1t5a1t5a1t5a1t,10
"""


_DEMO_VMARGS = """# OCassandraX demo — insecure vm.args
-name couchdb@127.0.0.1
-setcookie monster
-kernel inet_dist_listen_min 9100
-kernel inet_dist_listen_max 9200
"""


_DEMO_MEMCACHED = """# OCassandraX demo — insecure /etc/memcached.conf
-d
-m 64
-p 11211
-u root
-l 0.0.0.0
-U 11211
-c 100000
-A
-vv
"""


_DEMO_MC_SYSCONFIG = """# OCassandraX demo — RHEL /etc/sysconfig/memcached
PORT="11211"
USER="memcached"
MAXCONN="1024"
CACHESIZE="64"
OPTIONS=""
"""


_EXPECT: Dict[str, List[Tuple[str, str]]] = {'cassandra': [('OCX-C001', 'AllowAllAuthenticator'), ('OCX-C003', 'AllowAllAuthorizer'), ('OCX-C010', 'rpc_address 0.0.0.0'),
        ('OCX-C011', 'listen_address 0.0.0.0'), ('OCX-C012', 'CQL exposed without TLS'), ('OCX-C013', 'public broadcast_rpc_address'),
        ('OCX-C014', 'Thrift start_rpc'), ('OCX-C020', 'client encryption off'),
        ('OCX-C023', 'internode_encryption none'), ('OCX-C026', 'TLSv1 protocol'), ('OCX-C027', 'RC4 / static-RSA ciphers'),
        ('OCX-C028', "default keystore password 'cassandra'"), ('OCX-C040', 'Java UDFs'), ('OCX-C041', 'scripted UDFs'),
        ('OCX-C042', 'CVE-2021-44521 UDF threads off'), ('OCX-C043', 'allow_insecure_udfs'),
        ('OCX-C050', 'audit logging disabled'), ('OCX-C052', 'CDC'), ('OCX-C053', 'commitlog in /tmp'),
        ('OCX-C060', 'remote JMX without auth'), ('OCX-C061', 'remote JMX without SSL'), ('OCX-C062', 'world-readable JMX password file'),
('OCX-G003', "typo 'authentcator'"), ('OCX-G004', 'duplicate rpc_address'),
        ('OCX-G010', 'plaintext truststore password'), ('OCX-G011', 'world-readable yaml with secrets')],
    'cqlshrc': [('OCX-Q001', 'cassandra/cassandra'), ('OCX-Q003', 'remote without SSL'), ('OCX-Q004', 'validate = false')],
    'scylla': [('OCX-C002', 'TransitionalAuthenticator'), ('OCX-C003', 'AllowAllAuthorizer'), ('OCX-C012', 'CQL without TLS'),
        ('OCX-C020', 'client encryption off'), ('OCX-C024', 'internode dc only'), ('OCX-C025', 'no internode client auth'),
        ('OCX-C029', 'no endpoint verification'), ('OCX-C040', 'UDFs'), ('OCX-C050', 'audit none'), ('OCX-S010', 'Alternator without authorization'),
        ('OCX-S011', 'Alternator HTTP'), ('OCX-S012', 'REST API 0.0.0.0'), ('OCX-S013', 'Prometheus 0.0.0.0'), ('OCX-S014', 'developer_mode'),
        ('OCX-S017', 'Lua/WASM UDFs')],
    'couchdb': [('OCX-D002', 'plaintext admin'), ('OCX-D003', '-hashed- SHA-1 admin'), ('OCX-D004', 'PBKDF2 10 iterations'),
        ('OCX-D005', "admin password 'relax'"), ('OCX-D006', 'require_valid_user false'), ('OCX-D007', 'bind_address 0.0.0.0'),
        ('OCX-D008', 'CORS * with credentials'), ('OCX-D009', 'no TLS'), ('OCX-D011', 'SameSite unset'), ('OCX-D012', '7-day session'),
        ('OCX-D013', 'persistent cookies'), ('OCX-D014', 'weak cookie secret'), ('OCX-D015', 'users_db_public'),
        ('OCX-D016', 'users_db_security_editable'), ('OCX-D017', 'admin_only_all_dbs false'), ('OCX-D018', 'debug log'),
        ('OCX-D019', 'replicator TLS verify off'), ('OCX-D020', 'os_daemons'), ('OCX-D021', 'Erlang query server'),
        ('OCX-D022', 'CVE-2017-12635/12636 (2.1.0)'), ('OCX-D023', 'CVE-2022-24706 (<3.2.2)'),
        ('OCX-D030', "cookie 'monster'"), ('OCX-D033', 'Erlang dist unrestricted'), ('OCX-G010', 'replicator password')],
    'couch2': [('OCX-D001', 'admin party (no admins)')],
    'memcached': [('OCX-M001', '-l 0.0.0.0'), ('OCX-M002', 'UDP -U 11211 (CVE-2018-1000115)'), ('OCX-M003', 'no SASL'), ('OCX-M004', '-u root'),
        ('OCX-M005', '-c 100000'), ('OCX-M006', '-A shutdown'), ('OCX-M007', 'no TLS'), ('OCX-M008', '-vv')],
    'mc_sysconfig': [('OCX-M001', 'no -l (INADDR_ANY)'), ('OCX-M002', 'UDP default'), ('OCX-M003', 'no SASL')],
}


_EXPECT_PASS: Dict[str, List[str]] = {"cassandra": ["OCX-C009", "OCX-C019", "OCX-C068"], "couchdb": ["OCX-D029"], "memcached": ["OCX-M009"],
}


def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p


def _demo_check(rep: Dict[str, Any], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)


def _build_demo(tmp: Path) -> Tuple[Dict[str, Path], Dict[str, Path]]:
    w = tmp / "weak"
    h = tmp / "hard"
    weak: Dict[str, Path] = {}
    hard: Dict[str, Path] = {}
    weak["cassandra"] = _demo_write(w / "cassandra" / "cassandra.yaml", _DEMO_CASS, 0o644)
    _demo_write(w / "cassandra" / "cassandra-env.sh", _DEMO_ENV.format(d=str(w / "cassandra")), 0o644)
    _demo_write(w / "cassandra" / "jmxremote.password", "monitorRole QED\ncontrolRole R&D\n", 0o644)
    weak["cqlshrc"] = _demo_write(w / "home" / ".cassandra" / "cqlshrc", _DEMO_CQLSHRC, 0o644)
    weak["scylla"] = _demo_write(w / "scylla" / "scylla.yaml", _DEMO_SCYLLA, 0o644)
    _demo_write(w / "couchdb" / "etc" / "default.ini", _DEMO_COUCH_DEFAULT, 0o644)
    _demo_write(w / "couchdb" / "etc" / "local.ini", _DEMO_COUCH_LOCAL, 0o644)
    _demo_write(w / "couchdb" / "etc" / "vm.args", _DEMO_VMARGS, 0o644)
    _demo_write(w / "couchdb" / "releases" / "start_erl.data", "9.3 2.1.0\n", 0o644)
    weak["couchdb"] = w / "couchdb"
    weak["couch2"] = _demo_write(w / "couch2" / "local.ini", "[chttpd]\nbind_address = 127.0.0.1\n", 0o640)
    weak["memcached"] = _demo_write(w / "memcached.conf", _DEMO_MEMCACHED, 0o644)
    weak["mc_sysconfig"] = _demo_write(w / "sysconfig" / "memcached", _DEMO_MC_SYSCONFIG, 0o644)
    hard["cassandra"] = _demo_write(h / "cassandra" / "cassandra.yaml", TEMPLATES["cassandra"][1], 0o640)
    _demo_write(h / "cassandra" / "cassandra-env.sh", TEMPLATES["cassandra-env"][1], 0o640)
    hard["scylla"] = _demo_write(h / "scylla" / "scylla.yaml", TEMPLATES["scylla"][1], 0o640)
    _demo_write(h / "couchdb" / "etc" / "local.ini", TEMPLATES["couchdb"][1], 0o640)
    _demo_write(h / "couchdb" / "etc" / "vm.args", TEMPLATES["vm.args"][1], 0o600)
    _demo_write(h / "couchdb" / "releases" / "start_erl.data", "13.2 3.4.2\n", 0o644)
    hard["couchdb"] = h / "couchdb"
    hard["memcached"] = _demo_write(h / "memcached.conf", TEMPLATES["memcached"][1], 0o644)
    return weak, hard


def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ocassandrax-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        weak, hard = _build_demo(tmp)
        ctx = Ctx(None)
        res_w = audit_targets({"cassandra": [weak["cassandra"]], "cqlshrc": [weak["cqlshrc"]], "scylla": [weak["scylla"]],
                               "couchdb": [weak["couchdb"], weak["couch2"]], "memcached": [weak["memcached"], weak["mc_sysconfig"]]}, ctx)
        res_h = audit_targets({"cassandra": [hard["cassandra"]], "scylla": [hard["scylla"]], "couchdb": [hard["couchdb"]], "memcached": [hard["memcached"]]}, ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by_path = {r["path"]: r for r in res_w["reports"]}
        for key, label in (("cassandra", "weak cassandra.yaml + cassandra-env.sh"), ("cqlshrc", "weak cqlshrc"),
                           ("scylla", "weak scylla.yaml"), ("couchdb", "weak CouchDB stack + vm.args"),
                           ("couch2", "CouchDB without admins"), ("memcached", "weak memcached.conf"), ("mc_sysconfig", "RHEL sysconfig memcached")):
            rep = by_path.get(str(weak[key]))
            section(label)
            if rep is None:
                err("report missing for " + key)
                missed.append("report-" + key)
                continue
            _demo_check(rep, _EXPECT[key], missed)
        rc_w = by_path.get(str(weak["cassandra"]))
        if rc_w and rc_w["score"]["grade"] not in ("E", "F"):
            err("weak cassandra graded " + rc_w["score"]["grade"] + " (expected E/F)")
            missed.append("grade")
        section("hardened set (templates)")
        for rep in res_h["reports"]:
            bad = [f for f in rep["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + rep["target"] + " " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp")
            else:
                ok(Path(rep["target"]).name + ": no medium/high/critical (score " + str(rep["score"]["score"]) + ", grade " + rep["score"]["grade"] + ")")
        got_h = {f["rule"] for r in res_h["reports"] for f in r["findings"]}
        for k, rids in _EXPECT_PASS.items():
            for rid in rids:
                if rid in got_h:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised in hardened " + k)
                    missed.append(rid)
        if res_h["overall"]["score"] < 85:
            err("hardened overall score " + str(res_h["overall"]["score"]) + " < 85")
            missed.append("hardened-score")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            try:
                txt = fn(res_w)
                if fmt in ("json", "sarif"):
                    json.loads(txt)
                leaked = [m for m in _LEAK_MARKERS if m in txt]
                if leaked and not CONFIG.get("show_pass"):
                    raise ValueError("secret leaked into export: " + leaked[0][:4] + "…")
                ok("export " + fmt.upper() + " ok (" + str(len(txt)) + " bytes, no secrets)")
            except Exception as e:
                err("export " + fmt + " failed: " + str(e))
                missed.append("export-" + fmt)
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            n = sum(len(v) for v in _EXPECT.values())
            ok("Self-test passed — all " + str(n) + " expected detections present, hardened set clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
