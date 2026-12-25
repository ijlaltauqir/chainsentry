"""Alerts, and the exact bytes that are hashed as evidence."""

from __future__ import annotations

import hashlib
import json
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from eth_utils import keccak

from chainsentry.detector import ANOMALY, Prediction
from chainsentry.parser import LogEvent

SEVERITY = {
    "sqli": "high",
    "command_injection": "critical",
    "path_traversal": "high",
    "xss": "medium",
    "brute_force": "high",
    "scanner": "low",
    ANOMALY: "review",
}
GROUP_GAP_SECONDS = 300
MAX_SAMPLES = 3

Alert = dict[str, Any]


def canonical(alert: Alert) -> str:
    """One fixed text form per alert: sorted keys, no spaces, ASCII only, no floats."""
    return json.dumps(alert, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def alert_hash(body: str) -> bytes:
    return keccak(body.encode("ascii", errors="backslashreplace"))


def build_alerts(
    events: Sequence[LogEvent], predictions: Sequence[Prediction], model_hash: str
) -> list[Alert]:
    """Merge flagged requests into one alert per client, attack type and burst of activity."""
    groups: list[list[tuple[LogEvent, Prediction]]] = []
    latest: dict[tuple[str, str], list[tuple[LogEvent, Prediction]]] = {}
    for event, prediction in zip(events, predictions, strict=True):
        if not prediction.is_attack:
            continue
        key = (event.ip, prediction.category)
        group = latest.get(key)
        if group is None or (event.time - group[-1][0].time).total_seconds() > GROUP_GAP_SECONDS:
            group = latest[key] = []
            groups.append(group)
        group.append((event, prediction))
    return [_alert(group, model_hash) for group in groups]


def _alert(group: list[tuple[LogEvent, Prediction]], model_hash: str) -> Alert:
    strongest = max(group, key=lambda pair: pair[1].confidence)
    category = strongest[1].category
    raw = "\n".join(event.raw for event, _ in group)
    samples = list(dict.fromkeys(event.raw for event, _ in group))[:MAX_SAMPLES]
    return {
        "id": f"al_{secrets.token_hex(8)}",
        # Random, so nobody can guess an alert's content from its hash in someone else's proof.
        "salt": secrets.token_hex(16),
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "source_ip": group[0][0].ip,
        "category": category,
        "severity": SEVERITY[category],
        "confidence_percent": round(strongest[1].confidence * 100),
        "first_seen": min(e.time for e, _ in group).isoformat(),
        "last_seen": max(e.time for e, _ in group).isoformat(),
        "request_count": len(group),
        "reasons": list(strongest[1].reasons),
        "samples": samples,
        # Covers every matching log line, not only the samples kept here.
        "log_sha256": hashlib.sha256(raw.encode("utf-8", "surrogateescape")).hexdigest(),
        "model_sha256": model_hash,
    }
