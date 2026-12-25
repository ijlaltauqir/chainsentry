"""Ties the parts together: logs in, alerts out, evidence on chain, tampering exposed."""

from __future__ import annotations

import threading
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from chainsentry.chain import ChainBatch, Registry
from chainsentry.detector import Detector
from chainsentry.evidence import Alert, alert_hash, build_alerts
from chainsentry.features import FeatureExtractor
from chainsentry.merkle import merkle_proof, merkle_root
from chainsentry.parser import parse_lines
from chainsentry.store import Store, StoredAlert, StoredBatch

MAX_BATCH = 10_000


class EvidenceError(RuntimeError):
    """The request makes no sense for the evidence on file."""


@dataclass(frozen=True, slots=True)
class IngestResult:
    events: int
    skipped: int
    alerts: list[Alert]


@dataclass(frozen=True, slots=True)
class Finding:
    kind: str
    message: str
    batch: int | None = None
    alert_id: str | None = None


@dataclass(slots=True)
class Verification:
    batches_checked: int = 0
    alerts_checked: int = 0
    pending: int = 0  # alerts not on chain yet, so not protected yet
    findings: list[Finding] = field(default_factory=list)

    @property
    def intact(self) -> bool:
        return not self.findings


class Sentry:
    def __init__(
        self, store: Store, detector: Detector | None = None, registry: Registry | None = None
    ):
        self.store = store
        self._detector = detector
        self._registry = registry
        self._extractor = FeatureExtractor()
        self._lock = threading.RLock()

    @property
    def registry(self) -> Registry:
        if self._registry is None:
            raise EvidenceError("No registry is configured. Run: chainsentry deploy")
        return self._registry

    # --- detection ---

    def ingest(self, lines: Iterable[str]) -> IngestResult:
        if self._detector is None:
            raise EvidenceError("No model is loaded. Run: chainsentry train")
        parsed = list(parse_lines(lines))
        events = [e for e in parsed if e is not None]
        with self._lock:  # the extractor remembers what each client did recently
            rows = self._extractor.transform(events)
        predictions = self._detector.predict(rows)
        alerts = build_alerts(events, predictions, self._detector.fingerprint)
        self.store.add_alerts(alerts)
        return IngestResult(len(events), len(parsed) - len(events), alerts)

    # --- evidence ---

    def anchor(self) -> list[StoredBatch]:
        """Put every waiting alert on chain, one batch per model version."""
        with self._lock:
            # A batch without a chain id was interrupted: finish it before starting new ones.
            queue = [b for b in self.store.batches() if b.chain_batch_id is None]
            by_model: dict[str, list[StoredAlert]] = {}
            for alert in self.store.unanchored():
                if alert_hash(alert.body).hex() != alert.hash:
                    raise EvidenceError(f"Alert {alert.id} was changed before it was anchored")
                by_model.setdefault(alert.data["model_sha256"], []).append(alert)
            for model, alerts in by_model.items():
                for start in range(0, len(alerts), MAX_BATCH):
                    part = alerts[start : start + MAX_BATCH]
                    root = merkle_root([bytes.fromhex(a.hash) for a in part])
                    queue.append(self.store.create_batch(part, root.hex(), model))
            return [self._send(batch) for batch in queue]

    def _send(self, batch: StoredBatch) -> StoredBatch:
        root = bytes.fromhex(batch.root)
        chain_id, tx_hash = self.registry.find(root), None
        if chain_id is None:
            model = bytes.fromhex(batch.model_sha256)
            chain_id, tx_hash = self.registry.anchor(root, model, batch.alert_count)
        self.store.confirm_batch(batch.id, chain_id, tx_hash)
        return StoredBatch(
            batch.id, chain_id, batch.root, batch.model_sha256, batch.alert_count, tx_hash
        )

    def verify(self) -> Verification:
        """Compare every alert on disk with what the chain says was there."""
        registry = self.registry
        result = Verification()
        local = {b.chain_batch_id: b for b in self.store.batches() if b.chain_batch_id is not None}
        on_chain = [b for b in registry.batches() if b.sensor == registry.sender]
        for batch in on_chain:
            result.batches_checked += 1
            stored = local.pop(batch.id, None)
            if stored is None:
                result.findings.append(
                    Finding(
                        "batch_missing",
                        f"Batch {batch.id} with {batch.alert_count} alerts is on chain but was "
                        "deleted here",
                        batch.id,
                    )
                )
                continue
            alerts = self.store.alerts_in(stored.id)
            result.alerts_checked += len(alerts)
            result.findings += _check_batch(batch, stored, alerts)
        for chain_id in local:
            result.findings.append(
                Finding(
                    "batch_forged", f"Batch {chain_id} is stored here but not on chain", chain_id
                )
            )
        unconfirmed = [b for b in self.store.batches() if b.chain_batch_id is None]
        result.pending = len(self.store.unanchored()) + sum(b.alert_count for b in unconfirmed)
        return result

    def prove(self, alert_id: str) -> dict[str, Any]:
        """Build a file that proves one alert to an outsider without showing any other alert."""
        alert = self.store.alert(alert_id)
        if alert is None:
            raise EvidenceError(f"No alert with id {alert_id}")
        batch = next((b for b in self.store.batches() if b.id == alert.batch_id), None)
        if batch is None or batch.chain_batch_id is None:
            raise EvidenceError(f"Alert {alert_id} is not on chain yet. Run: chainsentry anchor")
        members = self.store.alerts_in(batch.id)
        hashes = [alert_hash(a.body) for a in members]
        if merkle_root(hashes) != self.registry.batch(batch.chain_batch_id).root:
            raise EvidenceError(
                f"Batch {batch.chain_batch_id} no longer matches the chain. Run: chainsentry verify"
            )
        index = next(i for i, a in enumerate(members) if a.id == alert_id)
        return {
            "format": "chainsentry-proof/1",
            "alert": alert.body,
            "proof": ["0x" + p.hex() for p in merkle_proof(hashes, index)],
            "batch_id": batch.chain_batch_id,
            "contract": self.registry.address,
            "chain_id": self.registry.chain_id,
        }


def check_proof(bundle: dict[str, Any], registry: Registry) -> ChainBatch:
    """Check a proof file against the chain. Raises EvidenceError if it does not hold.

    The contract address must come from the person checking, not from the file. A forger can
    deploy a contract of their own and name it in the file.
    """
    try:
        if bundle["format"] != "chainsentry-proof/1":
            raise EvidenceError("Unknown proof format")
        body, batch_id = str(bundle["alert"]), int(bundle["batch_id"])
        proof = [bytes.fromhex(p.removeprefix("0x")) for p in bundle["proof"]]
        contract, chain_id = str(bundle["contract"]), int(bundle["chain_id"])
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise EvidenceError("This is not a valid proof file") from error
    if any(len(p) != 32 for p in proof) or len(proof) > 64 or batch_id < 0:
        raise EvidenceError("This is not a valid proof file")
    if contract.lower() != registry.address.lower() or chain_id != registry.chain_id:
        raise EvidenceError("The proof was made for a different contract or chain")
    if not registry.verify_alert(batch_id, alert_hash(body), proof):
        raise EvidenceError("The alert does not match the chain. It was changed or never anchored.")
    return registry.batch(batch_id)


def _check_batch(
    chain: ChainBatch, stored: StoredBatch, alerts: list[StoredAlert]
) -> list[Finding]:
    findings: list[Finding] = []
    if stored.model_sha256 != chain.model_hash.hex():
        findings.append(
            Finding("model_changed", f"Batch {chain.id} names a different model", chain.id)
        )
    hashes = [alert_hash(a.body) for a in alerts]
    if len(alerts) == chain.alert_count and merkle_root(hashes) == chain.root:
        return findings

    # The chain proves that the batch changed. The stored hashes only help to say where. An
    # attacker can rewrite those too, which hides the place but never the change itself.
    start = len(findings)
    for alert, actual in zip(alerts, hashes, strict=True):
        if actual.hex() != alert.hash:
            message = f"Alert {alert.id} in batch {chain.id} was modified"
            findings.append(Finding("alert_modified", message, chain.id, alert.id))
    missing = chain.alert_count - len(alerts)
    if missing > 0:
        message = f"{missing} of {chain.alert_count} alerts were deleted from batch {chain.id}"
        findings.append(Finding("alert_deleted", message, chain.id))
    elif missing < 0:
        message = f"{-missing} alerts were added to batch {chain.id} after it was anchored"
        findings.append(Finding("alert_added", message, chain.id))
    if len(findings) == start:
        message = f"Batch {chain.id} does not match the chain, and its stored hashes were rewritten"
        findings.append(Finding("batch_rewritten", message, chain.id))
    return findings
