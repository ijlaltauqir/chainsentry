"""SQLite storage for alerts and batches.

Nothing here is trusted during verification. An attacker with access to the server can edit
this file, and the chain is what exposes that.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from chainsentry.evidence import Alert, alert_hash, canonical

_SCHEMA = """
CREATE TABLE IF NOT EXISTS batches (
    id             INTEGER PRIMARY KEY,
    chain_batch_id INTEGER UNIQUE,          -- NULL until the chain has confirmed the batch
    root           TEXT NOT NULL,
    model_sha256   TEXT NOT NULL,
    alert_count    INTEGER NOT NULL,
    tx_hash        TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    seq      INTEGER PRIMARY KEY AUTOINCREMENT,
    id       TEXT NOT NULL UNIQUE,
    body     TEXT NOT NULL,                 -- canonical JSON, exactly the bytes that are hashed
    hash     TEXT NOT NULL,
    batch_id INTEGER REFERENCES batches(id),
    position INTEGER
);
CREATE INDEX IF NOT EXISTS alerts_batch ON alerts(batch_id, position);
"""


@dataclass(frozen=True, slots=True)
class StoredAlert:
    id: str
    body: str
    hash: str
    batch_id: int | None
    position: int | None

    @property
    def data(self) -> Alert:
        return json.loads(self.body)


@dataclass(frozen=True, slots=True)
class StoredBatch:
    id: int
    chain_batch_id: int | None
    root: str
    model_sha256: str
    alert_count: int
    tx_hash: str | None


_ALERT = "SELECT id, body, hash, batch_id, position FROM alerts"
_BATCH = "SELECT id, chain_batch_id, root, model_sha256, alert_count, tx_hash FROM batches"


class Store:
    def __init__(self, path: Path | str):
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def _all(self, sql: str, *args: object) -> list[tuple]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    # --- alerts ---

    def add_alerts(self, alerts: Iterable[Alert]) -> None:
        rows = [(a["id"], body := canonical(a), alert_hash(body).hex()) for a in alerts]
        with self._transaction() as db:
            db.executemany("INSERT INTO alerts (id, body, hash) VALUES (?, ?, ?)", rows)

    def alert(self, alert_id: str) -> StoredAlert | None:
        rows = self._all(f"{_ALERT} WHERE id = ?", alert_id)
        return StoredAlert(*rows[0]) if rows else None

    def recent_alerts(self, limit: int = 100) -> list[StoredAlert]:
        return [StoredAlert(*r) for r in self._all(f"{_ALERT} ORDER BY seq DESC LIMIT ?", limit)]

    def alerts_in(self, batch_id: int) -> list[StoredAlert]:
        rows = self._all(f"{_ALERT} WHERE batch_id = ? ORDER BY position, seq", batch_id)
        return [StoredAlert(*r) for r in rows]

    def unanchored(self) -> list[StoredAlert]:
        return [StoredAlert(*r) for r in self._all(f"{_ALERT} WHERE batch_id IS NULL ORDER BY seq")]

    def alert_count(self) -> int:
        return self._all("SELECT COUNT(*) FROM alerts")[0][0]

    # --- batches ---

    def create_batch(self, alerts: list[StoredAlert], root: str, model_sha256: str) -> StoredBatch:
        """Reserve a batch before it goes to the chain, so a crash cannot lose track of it."""
        with self._transaction() as db:
            cursor = db.execute(
                "INSERT INTO batches (root, model_sha256, alert_count) VALUES (?, ?, ?)",
                (root, model_sha256, len(alerts)),
            )
            batch_id = cursor.lastrowid
            db.executemany(
                "UPDATE alerts SET batch_id = ?, position = ? WHERE id = ?",
                [(batch_id, i, a.id) for i, a in enumerate(alerts)],
            )
        return StoredBatch(int(batch_id or 0), None, root, model_sha256, len(alerts), None)

    def confirm_batch(self, batch_id: int, chain_batch_id: int, tx_hash: str | None) -> None:
        with self._transaction() as db:
            db.execute(
                "UPDATE batches SET chain_batch_id = ?, tx_hash = ? WHERE id = ?",
                (chain_batch_id, tx_hash, batch_id),
            )

    def batches(self) -> list[StoredBatch]:
        return [StoredBatch(*r) for r in self._all(f"{_BATCH} ORDER BY id")]
