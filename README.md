<h1 align="center">🦉 OTraceX</h1>

<p align="center"><b>Advanced TCP Path Tracer</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OReconnaissance-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OReconnaissance"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-2.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OTraceX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use OTraceX only on systems and networks you own
> or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OTraceX is fully open source.** The complete source code is published in
> this repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

OTraceX is a visual traceroute and network-path analysis tool. It can follow an established TCP session (firewall-bypass style), fall back to ICMP or UDP probes, enrich hops with PTR / ASN / GeoIP, measure RTT / jitter / loss, and export results to JSON / CSV / TXT / HTML / XML.

---

## 💭 Why I built this

Classic traceroute dies at the first firewall. I wanted a tracer that can ride an already-open TCP session, still fall back to ICMP / UDP, and hand me a clean hop report with ASN and GeoIP when I need it.

— Khaled.s.Haddad

---
## ✨ Features

- TCP session-based traceroute that injects PSH+ACK probes along an established flow
- Quick ICMP Trace and UDP Trace fallbacks when no active session is available
- Per-hop RTT / jitter / loss, PTR, ASN / Org and optional GeoIP enrichment
- Interface list, last-hops view, ping sweep and AS lookup helpers
- Export to JSON / CSV / TXT / HTML / XML
- Interactive menu; `--help` / `--self-test` from the CLI

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ and [Scapy](https://scapy.net/) (`pip install scapy`)
- Optional: `geoip2` for GeoIP features
- Live capture / raw sockets typically need **root** (`sudo`)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OTraceX` from the
[v1.0 release](https://github.com/owlsecx/OTraceX/releases/tag/v1.0):

```bash
chmod +x OTraceX
sudo ./OTraceX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OTraceX.git
cd OTraceX
pip install scapy
sudo python3 OTraceX.py
```

---

## 🚀 Usage

OTraceX is interactive. `--help` prints the reference page; `--self-test` runs an offline check:

```bash
sudo ./OTraceX
./OTraceX --self-test
./OTraceX --help
```

---

## 🗂️ Project layout

```
OTraceX.py     single-file source (TCP / ICMP / UDP traceroute + interactive menu)
LICENSE        GNU GPL-2.0 (verbatim)
```

---

## 🔍 Transparency

OTraceX is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
This tool links against [Scapy](https://scapy.net/) (GPL-2.0), so the tool as a
whole is distributed under GPL-2.0.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OTraceX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0 only](LICENSE) (SPDX: `GPL-2.0-only`).

This tool links against Scapy (GPL-2.0), so the tool as a whole is distributed
under GPL-2.0. Its full source code is published in this repository (`OTraceX.py`).

> Other OwlSec tools are separate, independent programs and remain under their
> own licences. This licence applies only to this repository.
