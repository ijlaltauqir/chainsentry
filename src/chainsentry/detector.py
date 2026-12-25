"""The detection model: a classifier for known attacks plus an anomaly detector for new ones."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from chainsentry.features import DESCRIPTIONS, FEATURES, FeatureExtractor
from chainsentry.parser import LogEvent
from chainsentry.traffic import ATTACKS, BENIGN, Sample, TrafficGenerator

ANOMALY = "anomaly"
MODEL_FILE = "model.joblib"
MANIFEST_FILE = "model.json"
_AUTH_WARMUP = 4  # a client's first failed logins look like a person mistyping a password
_WINDOW_AUTH = FEATURES.index("window_auth_failures")


class ModelError(RuntimeError):
    """The stored model is missing, altered or was made by another version."""


@dataclass(frozen=True, slots=True)
class Prediction:
    category: str  # "benign", one of ATTACKS, or "anomaly"
    confidence: float  # 0 to 1
    reasons: tuple[str, ...] = ()

    @property
    def is_attack(self) -> bool:
        return self.category != BENIGN


class Detector:
    def __init__(
        self,
        classifier: RandomForestClassifier,
        anomaly: IsolationForest,
        attack_threshold: float,
        anomaly_threshold: float,
        baseline: np.ndarray,
        fingerprint: str = "",
    ):
        self._classifier = classifier
        self._anomaly = anomaly
        self._attack_threshold = attack_threshold
        self._anomaly_threshold = anomaly_threshold
        self._baseline = baseline
        self._classes = [str(c) for c in classifier.classes_]
        self._benign = self._classes.index(BENIGN)
        #: SHA-256 of the model file. Recorded on chain next to every batch of alerts.
        self.fingerprint = fingerprint

    # --- training ---

    @classmethod
    def train(
        cls, seed: int = 7, families: Sequence[str] = ATTACKS, target_fpr: float = 0.001
    ) -> Detector:
        """Train on synthetic traffic. Thresholds are set on a second, separate set."""
        x, y = _dataset(TrafficGenerator(seed).generate(1200, 240, families))
        # Before a few failures there is nothing to tell brute force from a typing mistake.
        # Teaching the model otherwise would make it alert on people who mistype a password.
        keep = (y != "brute_force") | (x[:, _WINDOW_AUTH] > _AUTH_WARMUP)
        x, y = x[keep], y[keep]
        benign = x[y == BENIGN]

        classifier = RandomForestClassifier(
            n_estimators=150,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=seed,
            n_jobs=-1,
        ).fit(x, y)
        classifier.n_jobs = 1  # faster than starting workers for small batches
        anomaly = IsolationForest(n_estimators=150, max_samples=1024, random_state=seed)
        anomaly.fit(benign)

        x_cal, y_cal = _dataset(TrafficGenerator(seed + 1).generate(1200, 0))
        clean = x_cal[y_cal == BENIGN]
        benign_column = [str(c) for c in classifier.classes_].index(BENIGN)
        scores = 1 - classifier.predict_proba(clean)[:, benign_column]
        return cls(
            classifier,
            anomaly,
            attack_threshold=max(float(np.quantile(scores, 1 - target_fpr)), 0.5),
            anomaly_threshold=float(np.quantile(-anomaly.score_samples(clean), 1 - target_fpr)),
            baseline=np.median(benign, axis=0),
        )

    # --- inference ---

    def predict(self, rows: np.ndarray, explain: bool = True) -> list[Prediction]:
        if len(rows) == 0:
            return []
        probabilities = self._classifier.predict_proba(rows)
        attack = 1 - probabilities[:, self._benign]
        attack_only = probabilities.copy()
        attack_only[:, self._benign] = -1
        best = attack_only.argmax(axis=1)
        strangeness = -self._anomaly.score_samples(rows)

        out: list[Prediction] = []
        for i, row in enumerate(rows):
            if attack[i] >= self._attack_threshold:
                category, confidence = self._classes[best[i]], float(attack[i])
            elif strangeness[i] > self._anomaly_threshold:
                category, confidence = ANOMALY, float(min(strangeness[i], 1.0))
            else:
                out.append(Prediction(BENIGN, float(1 - attack[i])))
                continue
            reasons = self._explain(row, category) if explain else ()
            out.append(Prediction(category, round(confidence, 4), reasons))
        return out

    def _explain(self, row: np.ndarray, category: str, top: int = 3) -> tuple[str, ...]:
        """Name the features that mattered most for this one decision.

        Each feature is reset to its normal value in turn. The more the attack score drops,
        the more the decision depended on that feature.
        """
        changed = np.flatnonzero(row != self._baseline)
        if len(changed) == 0:
            return ()
        probes = np.tile(row, (len(changed) + 1, 1))
        probes[np.arange(len(changed)), changed] = self._baseline[changed]
        if category == ANOMALY:
            scores = -self._anomaly.score_samples(probes)
        else:
            scores = 1 - self._classifier.predict_proba(probes)[:, self._benign]
        drops = scores[-1] - scores[:-1]
        order = [i for i in np.argsort(-drops, kind="stable")[:top] if drops[i] > 0.005]
        if not order:  # several features agree, so losing any single one changes nothing
            scale = np.abs(row[changed] - self._baseline[changed]) / (
                np.abs(self._baseline[changed]) + 1
            )
            order = list(np.argsort(-scale, kind="stable")[:top])
        return tuple(f"{DESCRIPTIONS[FEATURES[changed[i]]]}: {row[changed[i]]:.3g}" for i in order)

    # --- storage ---

    def save(self, folder: Path) -> str:
        """Write the model and return its SHA-256 fingerprint."""
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = folder / MODEL_FILE
        temporary = path.with_suffix(".tmp")
        joblib.dump(
            {
                "classifier": self._classifier,
                "anomaly": self._anomaly,
                "attack_threshold": self._attack_threshold,
                "anomaly_threshold": self._anomaly_threshold,
                "baseline": self._baseline,
            },
            temporary,
            compress=3,
        )
        os.replace(temporary, path)
        self.fingerprint = _sha256(path)
        manifest = {
            "sha256": self.fingerprint,
            "features": list(FEATURES),
            "scikit_learn": sklearn.__version__,
        }
        (folder / MANIFEST_FILE).write_text(json.dumps(manifest, indent=2) + "\n")
        return self.fingerprint

    @classmethod
    def load(cls, folder: Path) -> Detector:
        """Load a model, refusing a file that does not match its recorded fingerprint.

        joblib files can run code when loaded, so the check happens before loading, not after.
        """
        path, manifest_path = folder / MODEL_FILE, folder / MANIFEST_FILE
        if not path.exists() or not manifest_path.exists():
            raise ModelError(f"No model in {folder}. Run: chainsentry train")
        try:
            manifest = json.loads(manifest_path.read_text())
            expected, features = manifest["sha256"], manifest["features"]
            version = manifest["scikit_learn"]
        except (ValueError, KeyError, TypeError) as error:
            raise ModelError(f"{manifest_path} is damaged. Run: chainsentry train") from error
        actual = _sha256(path)
        if actual != expected:
            raise ModelError(f"{path} was changed after training, so it was not loaded.")
        if features != list(FEATURES) or version != sklearn.__version__:
            raise ModelError("The model was made by another version. Run: chainsentry train")
        return cls(**joblib.load(path), fingerprint=actual)


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _dataset(samples: Sequence[Sample]) -> tuple[np.ndarray, np.ndarray]:
    events: list[LogEvent] = [s.event for s in samples]
    return FeatureExtractor().transform(events), np.array([s.label for s in samples])
