<h1 align="center">🦉 OUsbGuard</h1>

<p align="center"><b>USBGuard Policy & USB Authorization Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCore"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OUsbGuard is an offline, read-only USBGuard configuration auditor that parses rules.conf and usbguard-daemon.conf to evaluate USB device-authorization policy. It checks the default rule-set posture, implicit-policy target, present-device and insertion policies, allow-all rules and IPC access control. Findings are mapped to CWE and MITRE ATT&CK, scored and graded, and exported as TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- Parsers for usbguard rules.conf and usbguard-daemon.conf (RuleFile, policy and IPC directives)
- Rule-set analysis: allow-all rules, broad allow by class/vendor, ordering and implicit-deny gaps
- ImplicitPolicyTarget, PresentDevicePolicy and InsertedDevicePolicy posture checks
- IPC access control (IPCAllowedUsers/Groups), AuthorizedDefault and device-manager hardening
- File-permission and ownership checks on rule and daemon configuration
- CWE+ATT&CK mapping, score/grade and TXT/MD/JSON/CSV/SARIF export with --fail-on gating

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OUsbGuard.git
cd OUsbGuard
pip install .          # installs the `OUsbGuard` command
# or run it without installing:
python3 -m ousbguard
```

## 🚀 Usage

```bash
OUsbGuard --scan -f sarif -o usbguard.sarif
OUsbGuard --rules /etc/usbguard/rules.conf --daemon /etc/usbguard/usbguard-daemon.conf
OUsbGuard -r /mnt/image --fail-on high --json
OUsbGuard --demo
OUsbGuard --help

# without installing:
python3 -m ousbguard --help
```

## 🗂️ Project layout

A Python package (`ousbguard/`): `audit`, `audit_state`, `checks_daemon`, `checks_ipc`, `checks_permissions`, `checks_rules`, `checks_service`, `checks_udev`, `cli`, `config`, `constants`, `context`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `finding_model`, `interactive`, `knowledge`, `menu`, `parsers`, `render`, `rules`, `rules_parser`, `save`, `templates`, `ui`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OUsbGuard/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
