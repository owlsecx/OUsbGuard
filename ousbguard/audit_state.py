

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set
from .context import Ctx
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# AUDIT STATE
# ═══════════════════════════════════════════════════════════════

class Audit:
    """Collects parsed artefacts and findings for one target (a host or an offline root)."""

    def __init__(self, ctx: Ctx, found: Dict[str, Any]) -> None:
        self.ctx = ctx
        self.found = found
        self.findings: List[Dict[str, Any]] = []
        self.daemon: Dict[str, str] = {}
        self.daemon_lines: Dict[str, int] = {}
        self.daemon_disp = ""
        self.rules: List[Dict[str, Any]] = []
        self.rule_files: List[Path] = []
        self.ipc: Dict[str, Dict[str, Set[str]]] = {}
        self.service_enabled: Optional[bool] = None
        self.storage_disabled = False
        self.files_read = 0

    def add(self, *a: Any, **kw: Any) -> None:
        self.findings.append(finding(*a, **kw))

    def disp(self, p: Path) -> str:
        return self.ctx.display(p)

    @property
    def deployed(self) -> bool:
        return bool(self.found.get("daemon") or self.rule_files or self.found.get("usbguard_dir"))

    def dval(self, k: str, default: str = "") -> str:
        return self.daemon.get(k, default)

    def dline(self, k: str) -> int:
        return self.daemon_lines.get(k, 0)

    @property
    def implicit(self) -> str:
        return self.daemon.get("ImplicitPolicyTarget", "block")
