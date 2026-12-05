from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_YKEY_RE = re.compile(r"""^("[^"]*"|'[^']*'|[^"'#\[{\s-][^:]*?|-[^\s:][^:]*?)\s*:(?:\s+(.*))?$""")


def _strip_yaml_comment(s: str) -> str:
    out: List[str] = []
    q: Optional[str] = None
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'" and (i == 0 or s[i - 1] in " \t:-[{,"):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _split_flow(s: str) -> List[str]:
    parts: List[str] = []
    depth = 0
    q: Optional[str] = None
    cur: List[str] = []
    for ch in s:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
            continue
        if ch in "\"'":
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def yaml_scalar(s: str) -> Any:
    s = s.strip()
    if not s:
        return None
    if len(s) >= 2 and s[0] in "\"'" and s[-1] == s[0]:
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        return [yaml_scalar(x) for x in _split_flow(inner)] if inner else []
    if s.startswith("{") and s.endswith("}"):
        d: Dict[str, Any] = {}
        for part in _split_flow(s[1:-1]):
            if ":" in part:
                k, v = part.split(":", 1)
                d[k.strip().strip("\"'")] = yaml_scalar(v)
        return d
    if s in ("~", "null", "Null", "NULL"):
        return None
    return s


class YamlDoc:
    """Indentation-driven YAML subset parser with per-path line tracking."""

    def __init__(self, path: Path, display: Optional[str] = None) -> None:
        self.path = path
        self.display = display or str(path)
        self.data: Dict[str, Any] = {}
        self.lines: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []
        self.warnings: List[Tuple[int, str]] = []
        self.error: Optional[str] = None
        self.text: Optional[str] = None
        self.toks: List[List[Any]] = []

    def load(self) -> "YamlDoc":
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.error = str(e)
            return self
        return self.parse(text)

    def parse(self, text: str) -> "YamlDoc":
        self.text = text
        toks: List[List[Any]] = []
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            raw = lines[i].replace("\t", "    ")
            st = raw.strip()
            if not st or st.startswith("#") or st in ("---", "..."):
                i += 1
                continue
            body = _strip_yaml_comment(raw)
            if not body.strip():
                i += 1
                continue
            ind = len(body) - len(body.lstrip(" "))
            content = body.strip()
            toks.append([ind, content, i + 1])
            i += 1
        self.toks = toks
        try:
            if toks:
                data, pos = self._block(0, toks[0][0], "")
                if pos < len(toks):
                    self.warnings.append((toks[pos][2], "content after line " + str(toks[pos][2]) + " ignored (indentation)"))
                self.data = data if isinstance(data, dict) else {"_root": data}
        except (RecursionError, IndexError, ValueError) as e:
            self.error = "YAML parse error: " + type(e).__name__ + " " + str(e)
        return self

    @staticmethod
    def _is_item(c: str) -> bool:
        return c == "-" or c.startswith("- ")

    def _block(self, i: int, ind: int, path: str) -> Tuple[Any, int]:
        if self._is_item(self.toks[i][1]):
            return self._list(i, ind, path)
        return self._map(i, ind, path)

    def _map(self, i: int, ind: int, path: str) -> Tuple[Dict[str, Any], int]:
        d: Dict[str, Any] = {}
        n = len(self.toks)
        while i < n:
            t_ind, c, ln = self.toks[i]
            if t_ind < ind:
                break
            if t_ind > ind:
                self.warnings.append((ln, "unexpected indentation"))
                i += 1
                continue
            if self._is_item(c):
                break
            m = _YKEY_RE.match(c)
            if not m:
                self.warnings.append((ln, "not a key: value pair: " + c[:40]))
                i += 1
                continue
            key = m.group(1).strip().strip("\"'")
            rest = m.group(2) or ""
            kp = (path + "." + key) if path else key
            if key in d:
                self.dups.append((kp, ln))
            self.lines[kp] = ln
            i += 1
            if rest.strip() == "":
                if i < n and (self.toks[i][0] > ind or (self.toks[i][0] == ind and self._is_item(self.toks[i][1]))):
                    val, i = self._block(i, self.toks[i][0], kp)
                else:
                    val = None
            else:
                val = yaml_scalar(rest)
            d[key] = val
        return d, i

    def _list(self, i: int, ind: int, path: str) -> Tuple[List[Any], int]:
        lst: List[Any] = []
        n = len(self.toks)
        while i < n:
            t_ind, c, ln = self.toks[i]
            if t_ind != ind or not self._is_item(c):
                break
            kp = path + "[" + str(len(lst)) + "]"
            self.lines[kp] = ln
            rest = c[1:].lstrip()
            if not rest:
                i += 1
                if i < n and self.toks[i][0] > ind:
                    val, i = self._block(i, self.toks[i][0], kp)
                else:
                    val = None
            elif rest[0] not in "\"'[{" and _YKEY_RE.match(rest):
                off = ind + (len(c) - len(rest))
                self.toks[i] = [off, rest, ln]
                val, i = self._map(i, off, kp)
            else:
                val = yaml_scalar(rest)
                i += 1
            lst.append(val)
        return lst, i

    # ── accessors ─────────────────────────────────────────────
    def get(self, path: str, default: Any = None) -> Any:
        cur: Any = self.data
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return default
        return cur

    def has(self, path: str) -> bool:
        sentinel = object()
        return self.get(path, sentinel) is not sentinel

    def line(self, path: str) -> int:
        return self.lines.get(path, 0)

    def get_any(self, keys: Tuple[str, ...]) -> Tuple[Any, str]:
        for k in keys:
            if self.has(k):
                return self.get(k), k
        return None, keys[0]

    def walk(self, node: Any = None, path: str = "") -> List[Tuple[str, Any]]:
        """Flatten to (dotted-path, scalar) pairs."""
        node = self.data if node is None and path == "" else node
        out: List[Tuple[str, Any]] = []
        if isinstance(node, dict):
            for k, v in node.items():
                out.extend(self.walk(v, (path + "." + k) if path else k))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                out.extend(self.walk(v, path + "[" + str(i) + "]"))
        else:
            out.append((path, node))
        return out
