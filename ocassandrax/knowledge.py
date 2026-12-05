from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Optional, Set, Tuple

from .configuration import CONFIG

CASS_KEYS: Set[str] = set("""
authenticator authorizer role_manager network_authorizer cidr_authorizer roles_validity roles_validity_in_ms
permissions_validity permissions_validity_in_ms credentials_validity credentials_validity_in_ms
roles_update_interval permissions_update_interval credentials_update_interval
rpc_address rpc_interface listen_address listen_interface broadcast_address broadcast_rpc_address
listen_on_broadcast_address native_transport_port native_transport_port_ssl start_native_transport start_rpc
rpc_port storage_port ssl_storage_port native_transport_allow_older_protocols
client_encryption_options server_encryption_options
enable_user_defined_functions user_defined_functions_enabled enable_scripted_user_defined_functions
scripted_user_defined_functions_enabled enable_user_defined_functions_threads user_defined_functions_threads_enabled
allow_insecure_udfs allow_extra_insecure_udfs enable_materialized_views materialized_views_enabled
enable_sasi_indexes sasi_indexes_enabled audit_logging_options full_query_logging_options cdc_enabled
cdc_raw_directory data_file_directories commitlog_directory saved_caches_directory hints_directory
seed_provider cluster_name num_tokens endpoint_snitch
alternator_port alternator_https_port alternator_address alternator_enforce_authorization
alternator_write_isolation api_address api_port prometheus_address prometheus_port developer_mode
experimental experimental_features audit audit_categories audit_keyspaces audit_tables
""".split())


_CASS_KEY_ALIASES: Dict[str, Tuple[str, ...]] = {"udf":       ("enable_user_defined_functions", "user_defined_functions_enabled"),
    "scripted":  ("enable_scripted_user_defined_functions", "scripted_user_defined_functions_enabled"),
    "threads":   ("enable_user_defined_functions_threads", "user_defined_functions_threads_enabled"),
}


_COMMON_PASSWORDS: Set[str] = set("""
cassandra scylla scylladb changeit changeme password passw0rd secret admin admin123 administrator root toor
relax couchdb couch memcached memcache test test123 test1234 123456 12345678 qwerty letmein default welcome
keystore truststore keystorepass truststorepass cassandra123 monster guest demo s3cr3t secret123 p@ssw0rd
""".split())


_WEAK_CIPHER_RE = re.compile(r"(NULL|EXPORT|_anon_|ANON|RC4|_DES_|DES40|3DES|DES_EDE|_MD5|IDEA|SEED|" r"^TLS_RSA_WITH_|^SSL_RSA_|PSK)", re.I)


_LEGACY_PROTOCOLS: Set[str] = {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1", "SSL", "SSLV2HELLO"}


_TEMP_DIRS: Tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")


_SECRET_KEY_RE = re.compile(r"(password|passwd|secret|_key_?pass|cookie)$", re.I)


_ENV_REF_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^\$\{[^}]+\}$|^<[^>]+>$|^\{\{.*\}\}$")


def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_pass"):
        return s
    if not s:
        return "(empty)"
    return s[:1] + "*" * 6 + " (" + str(len(s)) + " chars)"


def is_placeholder(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(_ENV_REF_RE.match(s))


def secret_weakness(s: str, user: str = "") -> Optional[str]:
    """Return a reason string when a secret is weak, else None."""
    if s is None:
        return None
    v = str(s)
    if not v:
        return "empty"
    low = v.lower()
    if low in _COMMON_PASSWORDS:
        return "well-known default"
    if user and low == user.lower():
        return "equals the user name"
    if re.fullmatch(r"(.)\1+", v):
        return "single repeated character"
    if len(v) < 8:
        return "shorter than 8 characters"
    return None


def to_bool(v: Any, default: Optional[bool] = None) -> Optional[bool]:
    if v is None:
        return default
    if isinstance(v, bool):
        return v
    s = str(v).strip().strip("\"'").lower()
    if s in ("true", "yes", "on", "1", "y", "enabled"):
        return True
    if s in ("false", "no", "off", "0", "n", "disabled"):
        return False
    return default


def host_class(h: Any) -> str:
    """Classify a bind address: any / loopback / private / public / hostname / unset."""
    s = str(h if h is not None else "").strip().strip("\"'").strip("[]")
    if s == "":
        return "unset"
    if s in ("*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0", "any"):
        return "any"
    if s.lower() in ("localhost", "ip6-localhost", "localhost.localdomain"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(s.split("%")[0])
    except ValueError:
        return "hostname"
    if ip.is_unspecified:
        return "any"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"


def parse_duration_s(v: Any) -> Optional[float]:
    """Parse '2s', '1h', '2000ms', '3d' or plain ms integers (legacy *_in_ms keys)."""
    if v is None:
        return None
    s = str(v).strip().strip("\"'").lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(ms|s|m|h|d|us|µs|ns)?", s)
    if not m:
        return None
    n = float(m.group(1))
    unit = m.group(2) or "ms"
    mult = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return n * mult


def parse_version(s: str) -> Optional[Tuple[int, ...]]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", s or "")
    if not m:
        return None
    return tuple(int(x) for x in (m.group(1), m.group(2), m.group(3) or "0"))


def in_tmp(path: Any) -> bool:
    p = str(path or "").strip().strip("\"'")
    return any(p == d or p.startswith(d + "/") for d in _TEMP_DIRS)
