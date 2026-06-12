"""The uniform module interface.

Every recon capability subclasses :class:`ReconModule` and emits normalized
:class:`ResultRecord` objects. The orchestrator only knows about this
interface, so tools can be swapped (subfinder for sublist3r, amass, etc.)
without touching the core.

Concurrency note: ``run`` is intentionally synchronous in the initial build.
Phase 7 introduces the async runner; modules stay simple by exposing a plain
``run`` that the runner can schedule in a thread pool, while genuinely-async
modules may additionally override ``arun``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, TYPE_CHECKING

from core.schema import ResultRecord

if TYPE_CHECKING:
    from core.config import Config, Scope
    from core.store import Store


class Phase(str, Enum):
    PASSIVE = "passive"   # no direct contact with target infrastructure
    ACTIVE = "active"     # makes requests against target hosts


@dataclass
class ModuleContext:
    """Everything a module needs to do its job, passed in by the orchestrator.

    ``candidates`` carries hosts discovered by earlier modules (e.g. passive
    subdomains feeding the active brute-force / fingerprint stages).
    """

    target: str
    config: "Config"
    scope: "Scope"
    store: "Store"
    active_enabled: bool = False
    candidates: List[str] = field(default_factory=list)

    def in_scope(self, host: str) -> bool:
        return self.scope.in_scope(host)


class ModuleError(Exception):
    """Raised for a recoverable module failure. The orchestrator logs it and
    continues the run rather than crashing (graceful-failure requirement)."""


class ReconModule:
    """Base class for all modules. Subclasses set ``name`` and ``phase`` and
    implement :meth:`run`."""

    name: str = "base"
    phase: Phase = Phase.PASSIVE
    #: Human-readable one-liner shown in logs/reports.
    description: str = ""

    def __init__(self, context: ModuleContext) -> None:
        self.context = context

    # --- to implement -----------------------------------------------------
    def run(self) -> List[ResultRecord]:
        """Do the work and return normalized records. Override this."""
        raise NotImplementedError

    # --- helpers ----------------------------------------------------------
    @property
    def enabled(self) -> bool:
        """Active modules only run when active recon is explicitly enabled."""
        if self.phase is Phase.ACTIVE:
            return self.context.active_enabled
        return True

    def is_available(self) -> Optional[str]:
        """Return None if the module can run, or a human reason why it can't
        (missing API key, missing binary). The orchestrator skips + records it
        instead of crashing."""
        return None
