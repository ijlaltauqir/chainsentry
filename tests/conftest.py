from collections.abc import Iterator

import pytest

from chainsentry.chain import Registry, local_chain
from chainsentry.detector import Detector
from chainsentry.service import Sentry
from chainsentry.store import Store
from chainsentry.traffic import TrafficGenerator


@pytest.fixture(scope="session")
def detector(tmp_path_factory) -> Detector:
    model = Detector.train()
    model.save(tmp_path_factory.mktemp("model"))
    return model


@pytest.fixture
def registry() -> Registry:
    return Registry.deploy(local_chain())


@pytest.fixture(scope="session")
def log_lines() -> list[str]:
    return [s.event.raw for s in TrafficGenerator(5, "test").generate(60, 12)]


@pytest.fixture
def sentry(detector, registry, log_lines) -> Iterator[Sentry]:
    """Two anchored batches of real alerts."""
    store = Store(":memory:")
    sentry = Sentry(store, detector, registry)
    half = len(log_lines) // 2
    for part in (log_lines[:half], log_lines[half:]):
        sentry.ingest(part)
        sentry.anchor()
    yield sentry
    store.close()
