"""Measure the detector on traffic and payloads it has not seen."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from chainsentry.detector import ANOMALY, Detector, _dataset
from chainsentry.traffic import ATTACKS, BENIGN, TrafficGenerator


@dataclass(frozen=True, slots=True)
class FamilyResult:
    requests: int
    detected: int  # flagged as any attack
    named: int  # flagged as this exact attack
    attackers: int
    attackers_caught: int


@dataclass(frozen=True, slots=True)
class Report:
    benign_requests: int
    false_alarms: int
    families: dict[str, FamilyResult]

    @property
    def false_positive_rate(self) -> float:
        return self.false_alarms / self.benign_requests

    @property
    def precision(self) -> float:
        hits = sum(f.detected for f in self.families.values())
        return hits / (hits + self.false_alarms) if hits else 0.0

    @property
    def recall(self) -> float:
        total = sum(f.requests for f in self.families.values())
        return sum(f.detected for f in self.families.values()) / total


def evaluate(detector: Detector, seed: int = 1001, sessions: int = 2000) -> Report:
    samples = TrafficGenerator(seed, "test").generate(sessions, sessions // 10)
    rows, _ = _dataset(samples)
    predictions = detector.predict(rows, explain=False)

    false_alarms = benign = 0
    requests: dict[str, int] = defaultdict(int)
    detected: dict[str, int] = defaultdict(int)
    named: dict[str, int] = defaultdict(int)
    seen: dict[str, set[str]] = defaultdict(set)
    caught: dict[str, set[str]] = defaultdict(set)
    for sample, prediction in zip(samples, predictions, strict=True):
        label, ip = sample.label, sample.event.ip
        if label == BENIGN:
            benign += 1
            false_alarms += prediction.is_attack
            continue
        requests[label] += 1
        seen[label].add(ip)
        if prediction.is_attack:
            detected[label] += 1
            caught[label].add(ip)
            named[label] += prediction.category == label
    return Report(
        benign,
        false_alarms,
        {
            f: FamilyResult(requests[f], detected[f], named[f], len(seen[f]), len(caught[f]))
            for f in ATTACKS
        },
    )


def unseen_family_recall(seed: int = 7) -> dict[str, tuple[float, float]]:
    """For each attack type: hide it from training, then see how much is still caught.

    Returns (share of requests flagged, share flagged by the anomaly model alone).
    """
    results = {}
    for hidden in ATTACKS:
        detector = Detector.train(seed, [f for f in ATTACKS if f != hidden])
        samples = TrafficGenerator(1001, "test").generate(50, 40, [hidden])
        rows, labels = _dataset(samples)
        predictions = detector.predict(rows[labels == hidden], explain=False)
        flagged = sum(p.is_attack for p in predictions) / len(predictions)
        novel = sum(p.category == ANOMALY for p in predictions) / len(predictions)
        results[hidden] = (flagged, novel)
    return results


def format_report(report: Report) -> str:
    lines = [
        f"{'attack':<18} {'requests':>8} {'detected':>9} "
        f"{'named right':>12} {'attackers caught':>17}"
    ]
    for name, f in report.families.items():
        lines.append(
            f"{name:<18} {f.requests:>8} {f.detected / f.requests:>9.1%} "
            f"{f.named / f.requests:>12.1%} {f'{f.attackers_caught}/{f.attackers}':>17}"
        )
    lines += [
        "",
        f"precision     {report.precision:.1%}",
        f"recall        {report.recall:.1%}",
        f"false alarms  {report.false_alarms} in {report.benign_requests} normal requests "
        f"({report.false_positive_rate:.2%})",
    ]
    return "\n".join(lines)
