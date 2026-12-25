"""A complete run with simulated traffic and a throwaway blockchain."""

from __future__ import annotations

from chainsentry.chain import Registry, local_chain
from chainsentry.detector import Detector
from chainsentry.evidence import canonical
from chainsentry.service import EvidenceError, Sentry
from chainsentry.store import Store
from chainsentry.traffic import TrafficGenerator


def demo_sentry(detector: Detector, seed: int = 42, batches: int = 3) -> Sentry:
    """Analyse a few hours of traffic and put it on chain in several batches."""
    sentry = Sentry(Store(":memory:"), detector, Registry.deploy(local_chain()))
    lines = [s.event.raw for s in TrafficGenerator(seed, "test").generate(300, 18)]
    size = len(lines) // batches + 1
    for start in range(0, len(lines), size):
        sentry.ingest(lines[start : start + size])
        sentry.anchor()
    return sentry


def tamper(store: Store) -> str:
    """Do what an intruder with database access would do: point one alert at someone else.

    Only used by the demo and the tests, to show that verification notices.
    """
    for alert in reversed(store.recent_alerts(1000)):
        if alert.batch_id is not None and alert.data["source_ip"] != "198.51.100.7":
            changed = canonical({**alert.data, "source_ip": "198.51.100.7"})
            with store._transaction() as db:
                db.execute("UPDATE alerts SET body = ? WHERE id = ?", (changed, alert.id))
            return alert.id
    raise EvidenceError("There is no anchored alert left to change")
