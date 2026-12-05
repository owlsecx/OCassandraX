<h1 align="center">🦉 OCassandraX</h1>

<p align="center"><b>Offline NoSQL Wide-Column / Document-Store Config Auditor</b><br/>
Cassandra · ScyllaDB · CouchDB · Memcached — auth · TLS · JMX · UDF RCE · CORS</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAudit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCassandraX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only clusters you administer. OCassandraX reads configuration offline and changes nothing. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCassandraX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCassandraX audits the configuration of NoSQL wide-column and document stores —
**Cassandra**, **ScyllaDB**, **CouchDB** and **Memcached** — for the exposures
that get these databases popped: authentication disabled or weak, TLS missing,
JMX / Erlang remote access exposed, user-defined-function (UDF) RCE enabled,
permissive CORS and insecure cookies. Findings map to CWE / CVE / MITRE ATT&CK
with a 0–100 score, an A+…F grade and hardened config templates.

---

## 💭 Why I built this

"NoSQL" quietly means "no auth by default" far too often — a Cassandra with
`authenticator: AllowAllAuthenticator`, a CouchDB admin party, a Memcached
listening on 0.0.0.0. Each product hides these in a different config dialect
(`cassandra.yaml`, `local.ini`, `cassandra-env.sh`, memcached flags). I wanted
one offline auditor that parses all of them, checks the same security questions
(auth, TLS, JMX, UDF, CORS) and prints the fixed config — without touching a live
cluster. That is OCassandraX.

---

## ✨ Features

- **Cassandra / ScyllaDB** — `cassandra.yaml` / `scylla.yaml`, auth, TLS, UDF, JMX
- **CouchDB** — `default.ini` / `local.ini`, admin party, CORS, cookies
- **Memcached** — exposure, SASL, UDP amplification surface
- **cqlshrc** credential checks; JMX / Erlang VM args review
- YAML-lite and INI parsers tuned to each product's dialect
- Auto-discovery under a root (`--root` / `--scan`)
- CWE + CVE + MITRE ATT&CK mapping, 0–100 score, A+…F grade
- Hardened config templates; `--demo` self-test; `--fail-on` CI gate
- Exports TXT / MD / JSON / CSV / SARIF

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCassandraX` from the
[v1.0 release](https://github.com/owlsecx/OCassandraX/releases/tag/v1.0):

```bash
chmod +x OCassandraX
./OCassandraX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCassandraX.git
cd OCassandraX
python3 -m ocassandrax --help
```

---

## 🚀 Usage

```bash
OCassandraX                                   # interactive menu
OCassandraX --demo                            # self-test
OCassandraX --cassandra /etc/cassandra/cassandra.yaml
OCassandraX --root /mnt/image --scan --format sarif -o nosql.sarif --fail-on high
OCassandraX --list-rules
```

Run `python3 -m ocassandrax` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
ocassandrax/
ocassandrax/__init__.py
ocassandrax/__main__.py
ocassandrax/ansi.py
ocassandrax/audit.py
ocassandrax/cassandra_checks.py
ocassandrax/cli.py
ocassandrax/configuration.py
ocassandrax/couchdb_checks.py
ocassandrax/cqlshrc_checks.py
ocassandrax/demo.py
ocassandrax/discovery.py
ocassandrax/entry.py
ocassandrax/env_configs.py
ocassandrax/findings.py
ocassandrax/ini_parser.py
ocassandrax/knowledge.py
ocassandrax/memcached_checks.py
ocassandrax/menu.py
ocassandrax/modules.py
ocassandrax/paths.py
ocassandrax/rendering.py
ocassandrax/rules.py
ocassandrax/save.py
ocassandrax/scoring.py
ocassandrax/templates.py
ocassandrax/ui.py
ocassandrax/yaml_parser.py
```

---

## 🔍 Transparency

OCassandraX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OCassandraX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OCassandraX is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
