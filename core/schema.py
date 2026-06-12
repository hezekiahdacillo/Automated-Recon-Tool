"""Normalized result schema.

Every recon module emits records in ONE shape so that findings from
different tools can be correlated against each other. This module is the
single source of truth for that shape.

A record is:

    {type, value, source, confidence, metadata, timestamp, host, target}

The ``host`` field is the correlation key: a subdomain, the IP it resolves
to, the Shodan services on that IP and the technologies detected on it all
share the same ``host`` value, which lets the aggregator stitch a
host-centric view together.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional


def utcnow_iso() -> str:
    """UTC timestamp in ISO-8601 with a trailing Z."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class RecordType(str, Enum):
    """The kinds of findings a module can emit.

    Using ``str`` as a mixin means a ``RecordType`` is interchangeable with
    its string value, so records serialize cleanly and comparisons against
    plain strings work.
    """

    SUBDOMAIN = "subdomain"      # a hostname discovered for the target
    HOST = "host"                # a live/resolving host
    IP = "ip"                    # an IP address
    DNS_RECORD = "dns_record"    # an A/AAAA/CNAME/MX/TXT record
    EMAIL = "email"              # an email address
    PERSON = "person"            # a name / person
    PORT = "port"                # an open port
    SERVICE = "service"          # a service/banner on a port
    TECHNOLOGY = "technology"    # a detected technology (CMS, framework, server)
    CVE = "cve"                  # a vulnerability identifier
    URL = "url"                  # a URL
    ASN = "asn"                  # an autonomous system number
    ORG = "org"                  # an organization name

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.value


class Confidence(float, Enum):
    """Coarse confidence levels, stored as floats so callers can also pass
    an arbitrary 0.0-1.0 value when they have a finer signal."""

    LOW = 0.3
    MEDIUM = 0.6
    HIGH = 0.9
    CONFIRMED = 1.0


# Sources are free-form strings (module/tool names) but we name the common
# ones so they stay consistent across the codebase.
class Source:
    CRTSH = "crtsh"
    THE_HARVESTER = "theHarvester"
    SHODAN = "shodan"
    SUBLIST3R = "sublist3r"
    DNS_BRUTE = "dns_brute"
    DNS_RESOLVE = "dns_resolve"
    WAPPALYZER = "wappalyzer"
    CORRELATION = "correlation"


def _coerce_confidence(value: Any) -> float:
    if isinstance(value, Confidence):
        return float(value.value)
    try:
        f = float(value)
    except (TypeError, ValueError):
        return float(Confidence.MEDIUM.value)
    # clamp to [0, 1]
    return max(0.0, min(1.0, f))


def normalize_value(value: str) -> str:
    """Normalize a record value for comparison/dedup.

    Lowercase and strip surrounding whitespace and a trailing dot (common on
    FQDNs returned by DNS tooling).
    """
    if value is None:
        return ""
    return str(value).strip().strip(".").lower()


@dataclass
class ResultRecord:
    """A single normalized finding.

    Required: ``type``, ``value``, ``source``.
    Everything else has a sensible default so modules stay terse.
    """

    type: str
    value: str
    source: str
    confidence: float = field(default=float(Confidence.MEDIUM.value))
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utcnow_iso)
    host: Optional[str] = None
    target: Optional[str] = None

    def __post_init__(self) -> None:
        # Accept RecordType enums or raw strings for `type`.
        self.type = str(self.type.value) if isinstance(self.type, RecordType) else str(self.type)
        self.value = str(self.value).strip()
        self.source = str(self.source)
        self.confidence = _coerce_confidence(self.confidence)
        if self.metadata is None:
            self.metadata = {}
        # Default the correlation key to the value itself for host-like records.
        if self.host is None and self.type in (
            RecordType.SUBDOMAIN.value,
            RecordType.HOST.value,
        ):
            self.host = normalize_value(self.value)
        elif self.host is not None:
            self.host = normalize_value(self.host)

    # --- identity / dedup -------------------------------------------------
    def fingerprint(self) -> str:
        """Stable hash identifying a logically-unique finding.

        Two records with the same type/value/source/host are the "same"
        finding even if discovered at different times or with different
        metadata; the store merges them.
        """
        key = "|".join(
            [
                self.type,
                normalize_value(self.value),
                self.source,
                self.host or "",
            ]
        )
        return hashlib.sha1(key.encode("utf-8")).hexdigest()

    # --- serialization ----------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ResultRecord":
        return cls(
            type=data["type"],
            value=data["value"],
            source=data["source"],
            confidence=data.get("confidence", float(Confidence.MEDIUM.value)),
            metadata=data.get("metadata") or {},
            timestamp=data.get("timestamp") or utcnow_iso(),
            host=data.get("host"),
            target=data.get("target"),
        )


def make_record(
    type: "str | RecordType",
    value: str,
    source: str,
    *,
    confidence: "float | Confidence" = Confidence.MEDIUM,
    host: Optional[str] = None,
    target: Optional[str] = None,
    **metadata: Any,
) -> ResultRecord:
    """Convenience factory so modules can write::

        make_record(RecordType.SUBDOMAIN, "api.example.com", Source.CRTSH,
                    confidence=Confidence.HIGH, first_seen="...")

    Extra keyword args are folded into ``metadata``.
    """
    return ResultRecord(
        type=type,
        value=value,
        source=source,
        confidence=confidence,
        metadata=dict(metadata),
        host=host,
        target=target,
    )


# Basic validators reused by modules to avoid emitting junk records.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def is_domain(value: str) -> bool:
    return bool(_DOMAIN_RE.match(normalize_value(value)))


def is_email(value: str) -> bool:
    return bool(_EMAIL_RE.match(str(value).strip().lower()))
