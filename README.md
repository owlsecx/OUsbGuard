<h1 align="center">🦉 OUsbGuard</h1>

<p align="center"><b>USBGuard Policy & USB Authorization Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OUsbGuard/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OUsbGuard is an offline, read-only USBGuard configuration auditor that parses rules.conf and usbguard-daemon.conf to evaluate USB device-authorization policy. It checks the default rule-set posture, implicit-policy target, present-device and insertion policies, allow-all rules and IPC access control. Findings are mapped to CWE and MITRE ATT&CK, scored and graded, and exported as HTML, TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- Parsers for usbguard rules.conf and usbguard-daemon.conf (RuleFile, policy and IPC directives)
- Rule-set analysis: allow-all rules, broad allow by class/vendor, ordering and implicit-deny gaps
- ImplicitPolicyTarget, PresentDevicePolicy and InsertedDevicePolicy posture checks
- IPC access control (IPCAllowedUsers/Groups), AuthorizedDefault and device-manager hardening
- File-permission and ownership checks on rule and daemon configuration
- CWE+ATT&CK mapping, score/grade and HTML/TXT/MD/JSON/CSV/SARIF export with --fail-on gating
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any USBGuard setting is refused instead of graded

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
OUsbGuard --root ./image -o report.html            # the file name decides the format
OUsbGuard --root ./image --accept accepted.json    # known exceptions, see below
OUsbGuard --root ./image --baseline old.json       # new and resolved findings
OUsbGuard --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a USBGuard configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OUG-037", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`ousbguard/`): `audit`, `audit_state`, `checks_daemon`, `checks_ipc`, `checks_permissions`, `checks_rules`, `checks_service`, `checks_udev`, `cli`, `config`, `constants`, `context`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `finding_model`, `interactive`, `knowledge`, `menu`, `parsers`, `render`, `rules`, `rules_parser`, `save`, `templates`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OUsbGuard/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
