

from __future__ import annotations
from .deps import Any, Optional, Path, re, stat
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# CONTEXT, FILE-SYSTEM HELPERS & MASKING
# ═══════════════════════════════════════════════════════════════

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the target host to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

    @property
    def label(self) -> str:
        return str(self.root) if self.root else "localhost"

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def owner_uid(p: Path) -> Optional[int]:
    try:
        return p.stat().st_uid
    except OSError:
        return None

def expected_owner(ctx: Ctx) -> int:
    """uid that should own policy files: root on a live host, the owner of <root>/etc offline."""
    if ctx.root:
        u = owner_uid(ctx.real("/etc"))
        return 0 if u is None else u
    return 0

def read_text(p: Path, limit: int = 4 * 1024 * 1024) -> Optional[str]:
    try:
        with open(p, "rb") as f:
            data = f.read(limit)
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

_SENSITIVE_ATTR_RE = re.compile(
    r'(?P<k>\b(?:parent-hash|hash|serial)\s+(?:(?:all-of|one-of|none-of|equals-ordered|equals|match-all)\s*)?)'
    r'(?P<v>\{[^}]*\}|"(?:[^"\\]|\\.)*")')
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')

def _mask_quoted(m: "re.Match[str]") -> str:
    return '"' + mask_secret(m.group(1)) + '"'

def mask_text(s: Any) -> str:
    """Mask device hashes / parent-hashes / serial numbers inside free text or rule text."""
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets") or not s:
        return s
    def _sub(m: "re.Match[str]") -> str:
        return m.group("k") + _QUOTED_RE.sub(_mask_quoted, m.group("v"))
    s = _SENSITIVE_ATTR_RE.sub(_sub, s)
    # bare base64 sha256 digests that escaped attribute context
    return re.sub(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])",
                  lambda m: mask_secret(m.group(0)), s)
