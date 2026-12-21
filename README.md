<h1 align="center">🦉 OUsbGuard</h1>

<p align="center"><b>USBGuard Policy & USB Authorization Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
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

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
