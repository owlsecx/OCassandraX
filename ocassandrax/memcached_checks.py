from __future__ import annotations

from typing import Any, Dict, List

from .configuration import CONFIG
from .env_configs import MemcachedConf
from .knowledge import host_class
from .rules import finding

def check_memcached(mc: MemcachedConf) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    d = mc.display
    sock = mc.get("socket")
    sasl = "sasl" in mc.flags
    tls = "tls" in mc.flags or bool(mc.ext_value("ssl_chain_cert"))
    udp = mc.get("udp")
    exposed = False
    if sock:
        um = mc.get("umask")
        if um:
            try:
                if int(um, 8) & 0o007:
                    f.append(finding("OCX-M010", file=d, line=mc.line("umask"), evidence="-a " + um + " on " + sock))
            except ValueError:
                pass
    else:
        hosts = mc.listen_hosts()
        if not hosts:
            exposed = True
            f.append(finding("OCX-M001", file=d, evidence="no -l option → listens on all interfaces"))
        else:
            for (h, n), hh in zip(mc.listen, hosts):
                hc = host_class(hh)
                if hc in ("any", "public"):
                    exposed = True
                    f.append(finding("OCX-M001", file=d, line=n, evidence="-l " + h, severity="critical" if hc == "public" else None))
                elif hc in ("private", "hostname"):
                    exposed = True
        if exposed and not sasl:
            f.append(finding("OCX-M003", file=d, evidence="network listener without -S (SASL)"))
        if exposed and not tls:
            f.append(finding("OCX-M007", file=d, evidence="no -Z / ssl_chain_cert"))
    if udp is None:
        if not sock:
            f.append(finding("OCX-M002", file=d, severity="medium" if exposed else "low", evidence="-U not set — UDP 11211 enabled by default on memcached < 1.5.6"))
    elif udp.strip() not in ("0", ""):
        f.append(finding("OCX-M002", file=d, line=mc.line("udp"), evidence="-U " + udp, severity="critical" if exposed else "high"))
    user = mc.get("user")
    if user and user.strip() in ("root", "0"):
        f.append(finding("OCX-M004", file=d, line=mc.line("user"), evidence="-u " + user))
    conn = mc.get("conn")
    if conn:
        try:
            if int(conn) > int(CONFIG.get("max_memcached_conn", 65536)):
                f.append(finding("OCX-M005", file=d, line=mc.line("conn"), evidence="-c " + conn))
        except ValueError:
            pass
    if "shutdown" in mc.flags:
        f.append(finding("OCX-M006", file=d, line=mc.flags["shutdown"], evidence="-A / --enable-shutdown"))
    if mc.verbosity() >= 2:
        f.append(finding("OCX-M008", file=d, evidence="-" + "v" * mc.verbosity()))
    if (not exposed or sasl) and (udp is not None and udp.strip() == "0"):
        f.append(finding("OCX-M009", file=d, evidence=("socket " + sock) if sock else
                         ("listen " + ",".join(mc.listen_hosts()) + (" + SASL" if sasl else "") + ", UDP off")))
    for t, n in mc.unknown[:3]:
        f.append(finding("OCX-G005", file=d, line=n, evidence="unrecognised option '" + t + "'"))
    return f


def memcached_summary(mc: MemcachedConf) -> Dict[str, Any]:
    return {"role": "Memcached (" + mc.style + ")",
        "listen": mc.get("socket") and ("unix:" + str(mc.get("socket"))) or (",".join(mc.listen_hosts()) or "0.0.0.0 (default)"),
        "port": mc.get("port") or "11211", "udp": mc.get("udp") if mc.get("udp") is not None else "(default)",
        "sasl": "on" if "sasl" in mc.flags else "off", "tls": "on" if ("tls" in mc.flags or mc.ext_value("ssl_chain_cert")) else "off",
        "user": mc.get("user") or "-", "max conn": mc.get("conn") or "1024 (default)", "memory": (mc.get("memory") or "64") + " MB",
    }
