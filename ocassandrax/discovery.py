from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .configuration import CONFIG
from .findings import _SEV_RANK, sev_at_least

_SKIP_DIRS = {"proc", "sys", "dev", "run", ".git", "node_modules", "__pycache__", ".cache", "snap", "lost+found", "site-packages", "dist-packages"}


_SCAN_BASES = ("etc", "opt", "srv", "usr/local/etc", "usr/share/cassandra", "var/lib/couchdb", "home", "root")


def classify_path(p: Path) -> Optional[str]:
    n = p.name.lower()
    full = str(p).lower()
    if n == "scylla.yaml" or (n.endswith(".yaml") and n.startswith("scylla")):
        return "scylla"
    if n == "cassandra.yaml" or (n.endswith((".yaml", ".yml")) and n.startswith("cassandra")):
        return "cassandra"
    if n == "cqlshrc":
        return "cqlshrc"
    if n in ("local.ini", "default.ini") and "couch" in full:
        return "couchdb"
    if n in ("memcached.conf", "memcached") and ("etc" in full or "sysconfig" in full or "default" in full):
        return "memcached"
    if n.startswith("memcached") and n.endswith(".service"):
        return "memcached"
    if n.endswith(".conf") and n.startswith("memcached"):
        return "memcached"
    return None


def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    limit = limit or int(CONFIG.get("max_files", 400))
    depth_max = int(CONFIG.get("max_depth", 8))
    out: Dict[str, List[Path]] = {"cassandra": [], "scylla": [], "cqlshrc": [], "couchdb": [], "memcached": []}
    bases: List[Path] = []
    if str(root) == "/" or (root / "etc").is_dir():
        for b in _SCAN_BASES:
            if (root / b).is_dir():
                bases.append(root / b)
        if str(root) != "/":
            bases.append(root)
    else:
        bases.append(root)
    seen: Set[str] = set()
    couch_dirs: Set[str] = set()
    count = 0
    for base in bases:
        base_depth = len(base.parts)
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dp = Path(dirpath)
            if len(dp.parts) - base_depth >= depth_max:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fn in filenames:
                p = dp / fn
                try:
                    k = str(p.resolve())
                except OSError:
                    continue
                if k in seen:
                    continue
                kind = classify_path(p)
                if kind is None:
                    continue
                seen.add(k)
                if kind == "couchdb":
                    key = str(dp.resolve())
                    if key in couch_dirs:
                        continue
                    couch_dirs.add(key)
                    out["couchdb"].append(dp)
                else:
                    out[kind].append(p)
                count += 1
                if count >= limit:
                    return out
    return out


def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out


def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
