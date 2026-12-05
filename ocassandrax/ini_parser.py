from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

class IniEntry:
    __slots__ = ("section", "key", "value", "file", "line")

    def __init__(self, section: str, key: str, value: str, file: str, line: int) -> None:
        self.section, self.key, self.value, self.file, self.line = section, key, value, file, line


class IniFile:
    def __init__(self, path: Path, display: Optional[str] = None) -> None:
        self.path = path
        self.display = display or str(path)
        self.entries: List[IniEntry] = []
        self.sections: List[str] = []
        self.dups: List[IniEntry] = []
        self.warnings: List[Tuple[int, str]] = []
        self.error: Optional[str] = None
        self.text: Optional[str] = None

    def load(self) -> "IniFile":
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.error = str(e)
            return self
        return self.parse(text)

    def parse(self, text: str) -> "IniFile":
        self.text = text
        sec = ""
        seen: Set[Tuple[str, str]] = set()
        for n, raw in enumerate(text.splitlines(), 1):
            st = raw.strip()
            if not st or st[0] in ";#":
                continue
            m = re.match(r"^\[([^\]]+)\]\s*(?:[;#].*)?$", st)
            if m:
                sec = m.group(1).strip().lower()
                if sec not in self.sections:
                    self.sections.append(sec)
                continue
            if "=" in st:
                k, v = st.split("=", 1)
            else:
                self.warnings.append((n, "unparsable line: " + st[:40]))
                continue
            k = k.strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'" and sec not in ("cors",):
                v = v[1:-1]
            e = IniEntry(sec, k, v, self.display, n)
            key = (sec, k.lower())
            if key in seen:
                self.dups.append(e)
            seen.add(key)
            self.entries.append(e)
        return self

    def get(self, section: str, key: str) -> Optional[IniEntry]:
        hit = None
        for e in self.entries:
            if e.section == section.lower() and e.key.lower() == key.lower():
                hit = e
        return hit


class IniSet:
    """Ordered INI stack — later files override earlier ones (CouchDB semantics)."""

    def __init__(self, files: List[IniFile]) -> None:
        self.files = files
        self.merged: Dict[str, Dict[str, IniEntry]] = {}
        for f in files:
            for e in f.entries:
                self.merged.setdefault(e.section, {})[e.key.lower()] = e

    def entry(self, section: str, key: str) -> Optional[IniEntry]:
        return self.merged.get(section.lower(), {}).get(key.lower())

    def get(self, section: str, key: str, default: Optional[str] = None) -> Optional[str]:
        e = self.entry(section, key)
        return e.value if e is not None else default

    def first(self, pairs: List[Tuple[str, str]]) -> Optional[IniEntry]:
        for s, k in pairs:
            e = self.entry(s, k)
            if e is not None:
                return e
        return None

    def section(self, section: str) -> Dict[str, IniEntry]:
        return dict(self.merged.get(section.lower(), {}))

    def has_section(self, section: str) -> bool:
        return any(section.lower() in f.sections for f in self.files)
