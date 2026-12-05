from __future__ import annotations

from typing import Dict, List

from .ansi import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]


_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}


_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}


_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5


_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}


CATEGORIES: Dict[str, str] = {
    "c_auth":     "Cassandra/Scylla Authentication & Authorization",
    "c_net":      "Cassandra/Scylla Network Exposure",
    "c_tls":      "Cassandra/Scylla Encryption (client / internode)",
    "c_exec":     "Code Execution (UDF / scripted UDF)",
    "c_audit":    "Auditing, CDC & Data Directories",
    "c_jmx":      "JMX Remote Management (cassandra-env.sh)",
    "scylla":     "ScyllaDB Alternator / REST API",
    "cqlsh":      "cqlshrc Client Credentials",
    "couch_auth": "CouchDB Authentication & Admins",
    "couch_net":  "CouchDB Network, CORS & Sessions",
    "couch_tls":  "CouchDB TLS",
    "couch_erl":  "CouchDB Erlang Distribution & CVEs",
    "memcached":  "Memcached",
    "secrets":    "Secrets at Rest",
    "perms":      "File Permissions",
    "parser":     "Configuration Hygiene",
}


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
