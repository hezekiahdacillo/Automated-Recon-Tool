"""Results persistence.

A thin SQLite-backed store for normalized :class:`ResultRecord` objects.
SQLite is the default because it gives us dedup (via a UNIQUE fingerprint),
cheap querying for the correlation view, and a single-file artifact per run.
JSON import/export is provided for portability and for tests.

Dedup policy: records are keyed by :meth:`ResultRecord.fingerprint`
(type + normalized value + source + host). Re-inserting the "same" finding
merges metadata and keeps the higher confidence rather than duplicating.
"""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .schema import ResultRecord, RecordType, normalize_value

_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    fingerprint TEXT PRIMARY KEY,
    type        TEXT NOT NULL,
    value       TEXT NOT NULL,
    source      TEXT NOT NULL,
    confidence  REAL NOT NULL,
    metadata    TEXT NOT NULL,
    timestamp   TEXT NOT NULL,
    host        TEXT,
    target      TEXT
);
CREATE INDEX IF NOT EXISTS idx_records_type ON records(type);
CREATE INDEX IF NOT EXISTS idx_records_host ON records(host);
CREATE INDEX IF NOT EXISTS idx_records_value ON records(value);

CREATE TABLE IF NOT EXISTS run_meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


class Store:
    """Persistence for recon findings.

    Use as a context manager::

        with Store("data/run.db") as store:
            store.add(record)
            hosts = store.host_view()
    """

    def __init__(self, db_path: "str | Path" = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # --- lifecycle --------------------------------------------------------
    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    # --- writes -----------------------------------------------------------
    def add(self, record: ResultRecord) -> bool:
        """Insert one record. Returns True if newly inserted, False if merged
        into an existing one."""
        fp = record.fingerprint()
        existing = self._conn.execute(
            "SELECT confidence, metadata FROM records WHERE fingerprint = ?", (fp,)
        ).fetchone()

        if existing is None:
            self._conn.execute(
                """INSERT INTO records
                   (fingerprint, type, value, source, confidence, metadata, timestamp, host, target)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    fp,
                    record.type,
                    record.value,
                    record.source,
                    record.confidence,
                    json.dumps(record.metadata, default=str),
                    record.timestamp,
                    record.host,
                    record.target,
                ),
            )
            self._conn.commit()
            return True

        # Merge: union metadata, keep the higher confidence.
        merged_meta = json.loads(existing["metadata"]) if existing["metadata"] else {}
        merged_meta.update(record.metadata)
        new_conf = max(existing["confidence"], record.confidence)
        self._conn.execute(
            "UPDATE records SET metadata = ?, confidence = ? WHERE fingerprint = ?",
            (json.dumps(merged_meta, default=str), new_conf, fp),
        )
        self._conn.commit()
        return False

    def add_many(self, records: Iterable[ResultRecord]) -> int:
        """Add several records. Returns the count of newly-inserted ones."""
        inserted = 0
        for rec in records:
            if self.add(rec):
                inserted += 1
        return inserted

    def set_meta(self, key: str, value: Any) -> None:
        self._conn.execute(
            "INSERT INTO run_meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, json.dumps(value, default=str)),
        )
        self._conn.commit()

    def get_meta(self, key: str, default: Any = None) -> Any:
        row = self._conn.execute("SELECT value FROM run_meta WHERE key = ?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    # --- reads ------------------------------------------------------------
    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ResultRecord:
        return ResultRecord(
            type=row["type"],
            value=row["value"],
            source=row["source"],
            confidence=row["confidence"],
            metadata=json.loads(row["metadata"]) if row["metadata"] else {},
            timestamp=row["timestamp"],
            host=row["host"],
            target=row["target"],
        )

    def all(self) -> List[ResultRecord]:
        rows = self._conn.execute("SELECT * FROM records ORDER BY type, value").fetchall()
        return [self._row_to_record(r) for r in rows]

    def by_type(self, type_: "str | RecordType") -> List[ResultRecord]:
        t = type_.value if isinstance(type_, RecordType) else str(type_)
        rows = self._conn.execute(
            "SELECT * FROM records WHERE type = ? ORDER BY value", (t,)
        ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def by_host(self, host: str) -> List[ResultRecord]:
        rows = self._conn.execute(
            "SELECT * FROM records WHERE host = ? ORDER BY type, value",
            (normalize_value(host),),
        ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) AS c FROM records").fetchone()["c"]

    def count_by_type(self) -> Dict[str, int]:
        rows = self._conn.execute(
            "SELECT type, COUNT(*) AS c FROM records GROUP BY type"
        ).fetchall()
        return {r["type"]: r["c"] for r in rows}

    # --- correlation ------------------------------------------------------
    def hosts(self) -> List[str]:
        rows = self._conn.execute(
            "SELECT DISTINCT host FROM records WHERE host IS NOT NULL AND host != '' ORDER BY host"
        ).fetchall()
        return [r["host"] for r in rows]

    def host_view(self) -> List[Dict[str, Any]]:
        """Build the host-centric view used by reporting.

        For each correlation host, group its records into buckets
        (ips, ports, services, technologies, emails, cves, other) so the
        report can render one section per host.
        """
        buckets_template = {
            "ips": RecordType.IP.value,
            "ports": RecordType.PORT.value,
            "services": RecordType.SERVICE.value,
            "technologies": RecordType.TECHNOLOGY.value,
            "emails": RecordType.EMAIL.value,
            "cves": RecordType.CVE.value,
            "dns_records": RecordType.DNS_RECORD.value,
            "urls": RecordType.URL.value,
        }
        type_to_bucket = {v: k for k, v in buckets_template.items()}

        grouped: Dict[str, Dict[str, Any]] = {}
        for rec in self.all():
            host = rec.host
            if not host:
                continue
            entry = grouped.setdefault(
                host,
                {"host": host, "sources": set(), **{b: [] for b in buckets_template}, "other": []},
            )
            entry["sources"].add(rec.source)
            bucket = type_to_bucket.get(rec.type, "other")
            entry[bucket].append(rec.to_dict())

        # Make JSON-friendly (sets -> sorted lists) and stable order.
        result: List[Dict[str, Any]] = []
        for host in sorted(grouped):
            entry = grouped[host]
            entry["sources"] = sorted(entry["sources"])
            result.append(entry)
        return result

    # --- import / export --------------------------------------------------
    def export_json(self, path: "str | Path") -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "meta": {
                row["key"]: json.loads(row["value"])
                for row in self._conn.execute("SELECT key, value FROM run_meta").fetchall()
            },
            "records": [r.to_dict() for r in self.all()],
        }
        with path.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, default=str)
        return path

    def import_json(self, path: "str | Path") -> int:
        with Path(path).open("r", encoding="utf-8") as fh:
            payload = json.load(fh)
        for key, value in (payload.get("meta") or {}).items():
            self.set_meta(key, value)
        records = [ResultRecord.from_dict(d) for d in payload.get("records", [])]
        return self.add_many(records)
