

#!/usr/bin/env python3
# ============================================================
#      OUsbGuard — USBGuard Policy & USB Authorization Auditor
#     rules.conf | usbguard-daemon.conf | IPC ACLs | Kernel
#    BadUSB | HID | Mass-Storage | modprobe | udev | Grade
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Full USBGuard rule-language parser — targets, device
#          ids with wildcards, hash / parent-hash / serial / name /
#          via-port / with-interface / with-connect-type / if /
#          label, set operators (all-of, one-of, none-of, equals,
#          equals-ordered, match-all) and conditions
#   [NEW]  Daemon config audit — ImplicitPolicyTarget, Present-
#          Device/Controller policy, InsertedDevicePolicy,
#          AuthorizedDefault, AuditBackend, RuleFile / RuleFolder
#   [NEW]  Rule analysis — broad / wildcard allows, HID without
#          hash (BadUSB, ATT&CK T1200), mass storage, network /
#          vendor-specific interfaces, duplicated & shadowed rules
#   [NEW]  IPC — IPCAllowedUsers / Groups, IPCAccessControl.d
#          privilege files (Devices / Policy / Parameters modify)
#   [NEW]  Kernel — authorized_default, usbcore cmdline, usb-storage
#          / uas / firewire / thunderbolt modprobe blacklists
#   [NEW]  udev / udisks2 / dconf auto-mount & authorization bypass
#   [NEW]  File-permission and ownership checks, offline --root
#   [NEW]  Hashes & serials masked everywhere; CWE + MITRE ATT&CK
#   [NEW]  Weighted 0–100 score with A+…F grade
#   [NEW]  Hardened policy templates + rules.conf rewrite advisor
#   [NEW]  Export TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  Self-test --demo, CI gates --fail-on / --min-severity
#
#   Scope: configuration / policy auditing only — this tool does
#   NOT reconstruct USB device history (see OWL forensic tools).
# ============================================================

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
