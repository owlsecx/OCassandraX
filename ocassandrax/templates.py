from __future__ import annotations

from typing import Dict, Tuple

TEMPLATES: Dict[str, Tuple[str, str]] = {"cassandra": ("cassandra.yaml", """# ── OCassandraX hardened baseline — Apache Cassandra 4.x / 5.x (cassandra.yaml excerpt) ──
cluster_name: 'Production Cluster'
authenticator: PasswordAuthenticator
authorizer: CassandraAuthorizer
role_manager: CassandraRoleManager
roles_validity: 2s
seed_provider:
  - class_name: org.apache.cassandra.locator.SimpleSeedProvider
    parameters:
      - seeds: "10.0.0.11:7000,10.0.0.12:7000,10.0.0.13:7000"
listen_address: 10.0.0.11
rpc_address: 10.0.0.11
native_transport_port: 9042
start_rpc: false
client_encryption_options:
  enabled: true
  optional: false
  keystore: /etc/cassandra/tls/node.p12
  keystore_password: ${CASSANDRA_KEYSTORE_PASSWORD}
  require_client_auth: true
  truststore: /etc/cassandra/tls/truststore.p12
  truststore_password: ${CASSANDRA_TRUSTSTORE_PASSWORD}
  accepted_protocols: [TLSv1.3, TLSv1.2]
  cipher_suites: [TLS_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384]
server_encryption_options:
  internode_encryption: all
  optional: false
  require_client_auth: true
  require_endpoint_verification: true
  keystore: /etc/cassandra/tls/node.p12
  keystore_password: ${CASSANDRA_KEYSTORE_PASSWORD}
  truststore: /etc/cassandra/tls/truststore.p12
  truststore_password: ${CASSANDRA_TRUSTSTORE_PASSWORD}
  accepted_protocols: [TLSv1.3, TLSv1.2]
enable_user_defined_functions: false
enable_scripted_user_defined_functions: false
enable_user_defined_functions_threads: true
audit_logging_options:
  enabled: true
  logger:
    - class_name: BinAuditLogger
  audit_logs_dir: /var/log/cassandra/audit
  included_categories: AUTH,DCL,DDL
  excluded_categories:
data_file_directories:
  - /var/lib/cassandra/data
commitlog_directory: /var/lib/cassandra/commitlog
hints_directory: /var/lib/cassandra/hints
saved_caches_directory: /var/lib/cassandra/saved_caches
cdc_enabled: false
"""), "cassandra-env": ("cassandra-env.sh", """# ── OCassandraX hardened baseline — cassandra-env.sh (JMX section) ──
if [ "x$LOCAL_JMX" = "x" ]; then
    LOCAL_JMX=yes
fi
JMX_PORT="7199"
if [ "$LOCAL_JMX" = "yes" ]; then
  JVM_OPTS="$JVM_OPTS -Dcassandra.jmx.local.port=$JMX_PORT"
  JVM_OPTS="$JVM_OPTS -Dcom.sun.management.jmxremote.authenticate=true"
  JVM_OPTS="$JVM_OPTS -Dcom.sun.management.jmxremote.password.file=/etc/cassandra/jmxremote.password"
fi
"""), "scylla": ("scylla.yaml", """# ── OCassandraX hardened baseline — ScyllaDB 5.x / 6.x (scylla.yaml excerpt) ──
cluster_name: 'Production Scylla'
authenticator: PasswordAuthenticator
authorizer: CassandraAuthorizer
listen_address: 10.0.0.21
rpc_address: 10.0.0.21
native_transport_port: 9042
seed_provider:
  - class_name: org.apache.cassandra.locator.SimpleSeedProvider
    parameters:
      - seeds: "10.0.0.21,10.0.0.22,10.0.0.23"
api_address: 127.0.0.1
api_port: 10000
prometheus_address: 10.0.0.21
alternator_https_port: 8043
alternator_address: 10.0.0.21
alternator_enforce_authorization: true
developer_mode: false
audit: "table"
audit_categories: "AUTH,DCL,DDL,ADMIN"
client_encryption_options:
  enabled: true
  certificate: /etc/scylla/tls/node.crt
  keyfile: /etc/scylla/tls/node.key
  truststore: /etc/scylla/tls/ca.crt
  require_client_auth: true
server_encryption_options:
  internode_encryption: all
  certificate: /etc/scylla/tls/node.crt
  keyfile: /etc/scylla/tls/node.key
  truststore: /etc/scylla/tls/ca.crt
  require_client_auth: true
  require_endpoint_verification: true
"""), "couchdb": ("local.ini", """; ── OCassandraX hardened baseline — Apache CouchDB 3.x (local.ini) ──
[admins]
admin = -pbkdf2:sha256-<derived-key-hex>,<salt-hex>,600000
[chttpd]
bind_address = 127.0.0.1
port = 5984
require_valid_user = true
admin_only_all_dbs = true
enable_cors = false
[chttpd_auth]
require_valid_user = true
secret = <generate-with-openssl-rand-hex-32>
timeout = 600
allow_persistent_cookies = false
same_site = strict
iterations = 600000
users_db_public = false
[couchdb]
users_db_security_editable = false
[ssl]
enable = true
port = 6984
cert_file = /opt/couchdb/etc/cert/couchdb.pem
key_file = /opt/couchdb/etc/cert/privkey.pem
tls_versions = [tlsv1.2, tlsv1.3]
[log]
level = info
[replicator]
verify_ssl_certificates = true
"""), "vm.args": ("vm.args", """# ── OCassandraX hardened baseline — CouchDB vm.args ──
-name couchdb@127.0.0.1
-setcookie <generate-random-cookie-openssl-rand-hex-24>
-kernel inet_dist_use_interface {127,0,0,1}
-kernel inet_dist_listen_min 9100
-kernel inet_dist_listen_max 9100
"""), "memcached": ("memcached.conf", """# ── OCassandraX hardened baseline — /etc/memcached.conf (Debian / Ubuntu) ──
-d
-m 256
-p 11211
-U 0
-u memcache
-l 127.0.0.1
-c 1024
-v
"""),
}


def template_text(name: str) -> str:
    if name == "all":
        return "\n".join("##### " + fn + "\n" + body for fn, body in TEMPLATES.values())
    if name in TEMPLATES:
        return TEMPLATES[name][1]
    raise KeyError(name)
