"""Core: schema, config, store, and (later) the async runner + normalizer."""

from .schema import (
    ResultRecord,
    RecordType,
    Confidence,
    Source,
    make_record,
    is_domain,
    is_email,
    utcnow_iso,
)
from .config import Config, Scope, load_config
from .store import Store

__all__ = [
    "ResultRecord",
    "RecordType",
    "Confidence",
    "Source",
    "make_record",
    "is_domain",
    "is_email",
    "utcnow_iso",
    "Config",
    "Scope",
    "load_config",
    "Store",
]
