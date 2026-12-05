from __future__ import annotations

import difflib
import re
import shlex
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .configuration import CONFIG
from .knowledge import _SECRET_KEY_RE, is_placeholder
from .paths import is_group_writable, is_world_readable, is_world_writable, mode_str
from .rules import finding
from .yaml_parser import YamlDoc

class VmArgs:
    def __init__(self, path: Path, display: str) -> None:
        self.path = path
        self.display = display
        self.cookie: Optional[str] = None
        self.cookie_line = 0
        self.name: Optional[str] = None
        self.dist_iface: Optional[str] = None
        self.tls_dist = False
        self.error: Optional[str] = None

    def load(self) -> "VmArgs":
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.error = str(e)
            return self
        for n, raw in enumerate(text.splitlines(), 1):
            st = raw.split("#", 1)[0].strip()   # vm.args comments start with '#'
            if not st:
                continue
            m = re.match(r"^-setcookie\s+(\S+)", st)
            if m:
                self.cookie = m.group(1).strip("'\"")
                self.cookie_line = n
            m = re.match(r"^-(s?name)\s+(\S+)", st)
            if m:
                self.name = m.group(2)
            m = re.match(r"^-kernel\s+inet_dist_use_interface\s+(.+)$", st)
            if m:
                self.dist_iface = m.group(1).strip()
            if re.match(r"^-proto_dist\s+inet6?_tls\b", st) or st.startswith("-ssl_dist_optfile"):
                self.tls_dist = True
        return self


_DFLAG_RE = re.compile(r"-D([A-Za-z0-9_.]+)=(\"[^\"]*\"|'[^']*'|[^\s\"']+)")


class JvmEnv:
    """cassandra-env.sh plus jvm*.options — JMX related settings."""

    def __init__(self) -> None:
        self.files: List[str] = []
        self.local_jmx: List[Tuple[str, str, int]] = []
        self.flags: Dict[str, Tuple[str, str, int]] = {}
        self.jmx_port: Optional[str] = None

    def add(self, path: Path, display: str) -> None:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        self.files.append(display)
        for n, raw in enumerate(text.splitlines(), 1):
            st = raw.strip()
            if not st or st.startswith("#"):
                continue
            m = re.search(r"(?:^|[;\s])LOCAL_JMX=['\"]?(\w+)", st)
            if m:
                self.local_jmx.append((m.group(1).lower(), display, n))
            m = re.match(r"^JMX_PORT=['\"]?(\d+)", st)
            if m:
                self.jmx_port = m.group(1)
            for fm in _DFLAG_RE.finditer(st):
                self.flags[fm.group(1)] = (fm.group(2).strip("\"'"), display, n)

    def remote(self) -> Optional[Tuple[str, int]]:
        for v, d, n in self.local_jmx:
            if v in ("no", "false"):
                return d, n
        return None

    def flag(self, key: str) -> Optional[Tuple[str, str, int]]:
        return self.flags.get(key)


_MC_VALUE_OPTS: Dict[str, str] = {'-l': 'listen', '--listen': 'listen', '-p': 'port', '--port': 'port', '-U': 'udp', '--udp-port': 'udp', '-u': 'user',
    '--user': 'user', '-c': 'conn', '--conn-limit': 'conn', '-m': 'memory', '--memory-limit': 'memory', '-s': 'socket',
    '--unix-socket': 'socket', '-a': 'umask', '--unix-mask': 'umask', '-t': 'threads', '--threads': 'threads', '-o': 'ext',
    '--extended': 'ext', '-R': 'reqs', '-B': 'proto', '--protocol': 'proto', '-I': 'maxitem', '--max-item-size': 'maxitem',
    '-P': 'pidfile', '--pidfile': 'pidfile', '-f': 'factor', '-n': 'minsize', '-D': 'delim', '-b': 'backlog',
}


_MC_FLAG_OPTS: Dict[str, str] = {'-S': 'sasl', '--enable-sasl': 'sasl', '-A': 'shutdown', '--enable-shutdown': 'shutdown', '-Z': 'tls', '--enable-ssl': 'tls',
    '-d': 'daemon', '--daemon': 'daemon', '-k': 'lockmem', '-M': 'noevict', '-r': 'coredump', '-L': 'largepages', '-v': 'v1', '-vv': 'v2', '-vvv': 'v3',
}


class MemcachedConf:
    def __init__(self, path: Path, display: str) -> None:
        self.path = path
        self.display = display
        self.style = "debian"
        self.opts: Dict[str, Tuple[str, int]] = {}
        self.listen: List[Tuple[str, int]] = []
        self.ext: List[Tuple[str, int]] = []
        self.flags: Dict[str, int] = {}
        self.unknown: List[Tuple[str, int]] = []
        self.error: Optional[str] = None

    def load(self) -> "MemcachedConf":
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.error = str(e)
            return self
        return self.parse(text)

    def parse(self, text: str) -> "MemcachedConf":
        toks: List[Tuple[str, int]] = []
        if re.search(r"^\s*ExecStart\s*=", text, re.M):
            self.style = "systemd"
            for n, raw in enumerate(text.splitlines(), 1):
                m = re.match(r"^\s*ExecStart\s*=\s*-?(.*)$", raw)
                if m and m.group(1).strip():
                    try:
                        parts = shlex.split(m.group(1))
                    except ValueError:
                        parts = m.group(1).split()
                    toks = [(p, n) for p in parts[1:]]
        elif re.search(r"^\s*(OPTIONS|PORT|USER|MAXCONN|CACHESIZE)\s*=", text, re.M):
            self.style = "sysconfig"
            for n, raw in enumerate(text.splitlines(), 1):
                st = raw.strip()
                if not st or st.startswith("#"):
                    continue
                m = re.match(r"^(?:export\s+)?([A-Z_]+)\s*=\s*(.*)$", st)
                if not m:
                    continue
                try:
                    vals = shlex.split(m.group(2), comments=True)
                except ValueError:
                    vals = [m.group(2).strip("\"'")]
                val = " ".join(vals)
                var = m.group(1)
                if var == "OPTIONS":
                    try:
                        toks.extend((p, n) for p in shlex.split(val))
                    except ValueError:
                        toks.extend((p, n) for p in val.split())
                elif var == "PORT" and val:
                    toks.extend([("-p", n), (val, n)])
                elif var == "USER" and val:
                    toks.extend([("-u", n), (val, n)])
                elif var == "MAXCONN" and val:
                    toks.extend([("-c", n), (val, n)])
                elif var == "CACHESIZE" and val:
                    toks.extend([("-m", n), (val, n)])
        else:
            for n, raw in enumerate(text.splitlines(), 1):
                st = raw.strip()
                if not st or st.startswith("#"):
                    continue
                try:
                    parts = shlex.split(st, comments=True)
                except ValueError:
                    parts = st.split()
                toks.extend((p, n) for p in parts)
        self._consume(toks)
        return self

    def _set(self, name: str, val: str, n: int) -> None:
        if name == "listen":
            for part in val.split(","):
                if part.strip():
                    self.listen.append((part.strip(), n))
        elif name == "ext":
            for part in val.split(","):
                if part.strip():
                    self.ext.append((part.strip(), n))
        else:
            self.opts[name] = (val, n)

    def _consume(self, toks: List[Tuple[str, int]]) -> None:
        i = 0
        while i < len(toks):
            t, n = toks[i]
            if "=" in t and t.startswith("--"):
                k, v = t.split("=", 1)
                if k in _MC_VALUE_OPTS:
                    self._set(_MC_VALUE_OPTS[k], v, n)
                elif k in _MC_FLAG_OPTS:
                    self.flags[_MC_FLAG_OPTS[k]] = n
                else:
                    self.unknown.append((t, n))
                i += 1
                continue
            if t in _MC_FLAG_OPTS:
                self.flags[_MC_FLAG_OPTS[t]] = n
                i += 1
                continue
            if t in _MC_VALUE_OPTS:
                v = toks[i + 1][0] if i + 1 < len(toks) else ""
                self._set(_MC_VALUE_OPTS[t], v, n)
                i += 2
                continue
            if len(t) > 2 and t[:2] in _MC_VALUE_OPTS and t.startswith("-") and not t.startswith("--"):
                self._set(_MC_VALUE_OPTS[t[:2]], t[2:], n)        # -p11211 style
                i += 1
                continue
            if re.fullmatch(r"-v{1,3}", t):
                self.flags["v" + str(len(t) - 1)] = n
                i += 1
                continue
            self.unknown.append((t, n))
            i += 1

    def get(self, name: str) -> Optional[str]:
        v = self.opts.get(name)
        return v[0] if v else None

    def line(self, name: str) -> int:
        v = self.opts.get(name)
        if v:
            return v[1]
        return self.flags.get(name, 0)

    def ext_value(self, key: str) -> Optional[str]:
        for e, _n in self.ext:
            k, _, v = e.partition("=")
            if k.strip() == key:
                return v.strip() or "true"
        return None

    def verbosity(self) -> int:
        return max([int(k[1]) for k in self.flags if re.fullmatch(r"v\d", k)] or [0])

    def listen_hosts(self) -> List[str]:
        out = []
        for h, _n in self.listen:
            hh = h
            if hh.startswith("["):
                hh = hh[1:].split("]", 1)[0]
            elif hh.count(":") == 1:
                hh = hh.split(":", 1)[0]
            out.append(hh)
        return out


def check_perms(path: Path, display: str, has_secret: bool = False) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True) or not path.exists():
        return f
    if is_world_writable(path):
        f.append(finding("OCX-G001", file=display, evidence="mode " + mode_str(path)))
    elif is_group_writable(path):
        f.append(finding("OCX-G002", file=display, evidence="mode " + mode_str(path)))
    if has_secret and is_world_readable(path):
        f.append(finding("OCX-G011", file=display, evidence="mode " + mode_str(path) + " and contains secrets"))
    return f


def _typo_checks(keys: List[Tuple[str, int]], known: Set[str], display: str) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    for k, ln in keys:
        if k in known:
            continue
        close = difflib.get_close_matches(k, list(known), n=1, cutoff=0.86)
        if close:
            f.append(finding("OCX-G003", file=display, line=ln, evidence="'" + k + "' — did you mean '" + close[0] + "'?"))
    return f


def _doc_secrets(doc: YamlDoc) -> List[Tuple[str, Any, int]]:
    out = []
    for path, val in doc.walk():
        leaf = path.rsplit(".", 1)[-1]
        if _SECRET_KEY_RE.search(leaf) and val not in (None, "") and not is_placeholder(val):
            out.append((path, val, doc.line(path)))
    return out
