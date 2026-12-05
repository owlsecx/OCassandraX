from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .ini_parser import IniFile
from .knowledge import host_class, mask_secret, secret_weakness, to_bool
from .rules import finding

def check_cqlshrc(ini: IniFile) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    d = ini.display
    u = ini.get("authentication", "username")
    p = ini.get("authentication", "password")
    host = ini.get("connection", "hostname")
    ssl_e = ini.get("connection", "ssl")
    if u and p and u.value == "cassandra" and p.value == "cassandra":
        f.append(finding("OCX-Q001", file=d, line=p.line, evidence="username=cassandra password=" + mask_secret(p.value)))
    elif p and p.value:
        why = secret_weakness(p.value, u.value if u else "")
        f.append(finding("OCX-Q002", file=d, line=p.line, evidence="password = " + mask_secret(p.value) + ((" (" + why + ")") if why else ""),
                         severity="high" if why else None))
    if host and host_class(host.value) not in ("loopback", "unset") and not to_bool(ssl_e.value if ssl_e else None, False):
        f.append(finding("OCX-Q003", file=d, line=host.line, evidence="hostname=" + host.value + " ssl=" + (ssl_e.value if ssl_e else "(unset)")))
    v = ini.get("ssl", "validate")
    if v and to_bool(v.value) is False:
        f.append(finding("OCX-Q004", file=d, line=v.line, evidence="[ssl] validate = " + v.value))
    summ = {"role": "cqlshrc", "user": u.value if u else "-", "host": host.value if host else "127.0.0.1", "ssl": ssl_e.value if ssl_e else "false"}
    return f, summ
