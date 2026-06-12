"""Configuration loading.

Loads ``config.yaml`` and exposes it via dotted access. Two rules matter:

1. Secrets never live in code. Any value written as ``${ENV_VAR}`` is read
   from the environment at load time, so ``config.yaml`` can be committed
   without the real key (and the real file is .gitignored regardless).
2. Scope is a first-class input. The config carries the allowed scope rules
   and the loader exposes a ``Scope`` helper used to gate active modules.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

try:
    import yaml
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "PyYAML is required. Install dependencies with: pip install -r requirements.txt"
    ) from exc


_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

DEFAULT_CONFIG_NAMES = ("config.yaml", "config.example.yaml")


def _interpolate_env(obj: Any) -> Any:
    """Recursively replace ``${VAR}`` with the environment value (or '' if unset)."""
    if isinstance(obj, str):
        return _ENV_PATTERN.sub(lambda m: os.environ.get(m.group(1), ""), obj)
    if isinstance(obj, dict):
        return {k: _interpolate_env(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_interpolate_env(v) for v in obj]
    return obj


class Config:
    """Thin wrapper over the parsed YAML dict with dotted ``get`` access."""

    def __init__(self, data: Dict[str, Any], path: Optional[Path] = None) -> None:
        self._data = data or {}
        self.path = path

    def get(self, dotted_key: str, default: Any = None) -> Any:
        """Fetch ``a.b.c`` from the nested config, returning ``default`` if absent."""
        node: Any = self._data
        for part in dotted_key.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return default
        return node

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __contains__(self, key: str) -> bool:
        return key in self._data

    @property
    def raw(self) -> Dict[str, Any]:
        return self._data

    @property
    def scope(self) -> "Scope":
        return Scope.from_config(self)

    # --- convenience accessors -------------------------------------------
    def api_key(self, service: str) -> Optional[str]:
        val = self.get(f"api_keys.{service}")
        return val or None

    def rate_limit(self, service: str, default: float = 5.0) -> float:
        return float(self.get(f"rate_limits.{service}", self.get("rate_limits.default", default)))


def load_config(path: "str | Path | None" = None) -> Config:
    """Load config from ``path`` or the first default file next to the package.

    Resolution order when ``path`` is None:
      1. ``$RECON_CONFIG`` if set
      2. ``config.yaml`` in the package root
      3. ``config.example.yaml`` in the package root (fallback so the tool
         still runs out of the box, just without secrets)
    """
    candidates: List[Path] = []
    if path:
        candidates.append(Path(path))
    else:
        env_path = os.environ.get("RECON_CONFIG")
        if env_path:
            candidates.append(Path(env_path))
        pkg_root = Path(__file__).resolve().parent.parent
        for name in DEFAULT_CONFIG_NAMES:
            candidates.append(pkg_root / name)

    for candidate in candidates:
        if candidate.is_file():
            with candidate.open("r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            data = _interpolate_env(data)
            return Config(data, path=candidate)

    raise FileNotFoundError(
        "No config file found. Looked for: "
        + ", ".join(str(c) for c in candidates)
        + ". Copy config.example.yaml to config.yaml."
    )


@dataclass
class Scope:
    """Authorization scope. Active modules must check ``in_scope`` before
    contacting any host.

    ``domains`` are allowed apex domains (subdomains included).
    ``out_of_scope`` always wins over the allow list.
    """

    domains: List[str] = field(default_factory=list)
    ip_ranges: List[str] = field(default_factory=list)
    out_of_scope: List[str] = field(default_factory=list)
    authorization_note: str = ""

    @classmethod
    def from_config(cls, config: Config) -> "Scope":
        node = config.get("scope", {}) or {}
        return cls(
            domains=[d.lower().strip().lstrip(".") for d in (node.get("domains") or [])],
            ip_ranges=list(node.get("ip_ranges") or []),
            out_of_scope=[d.lower().strip().lstrip(".") for d in (node.get("out_of_scope") or [])],
            authorization_note=node.get("authorization_note", "") or "",
        )

    def _matches_domain(self, host: str, patterns: Iterable[str]) -> bool:
        host = host.lower().strip().strip(".")
        for pat in patterns:
            if host == pat or host.endswith("." + pat):
                return True
        return False

    def in_scope(self, host: str) -> bool:
        """True if ``host`` is covered by an allowed domain and not excluded."""
        if not host:
            return False
        if self._matches_domain(host, self.out_of_scope):
            return False
        return self._matches_domain(host, self.domains)

    def filter(self, hosts: Iterable[str]) -> List[str]:
        return [h for h in hosts if self.in_scope(h)]

    def is_empty(self) -> bool:
        return not self.domains and not self.ip_ranges

    def describe(self) -> str:
        parts = []
        if self.domains:
            parts.append("domains: " + ", ".join(self.domains))
        if self.ip_ranges:
            parts.append("ip_ranges: " + ", ".join(self.ip_ranges))
        if self.out_of_scope:
            parts.append("excluded: " + ", ".join(self.out_of_scope))
        return "; ".join(parts) if parts else "(empty scope)"
