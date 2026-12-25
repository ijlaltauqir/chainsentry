import time

import pytest

from chainsentry import features
from chainsentry.features import FEATURES, FeatureExtractor, decode
from chainsentry.parser import parse_line


def event(target="/", ip="192.0.2.1", status=200, second=0, method="GET"):
    return parse_line(
        f"{ip} - - [10/Oct/2026:13:{second // 60:02}:{second % 60:02} +0000] "
        f'"{method} {target} HTTP/1.1" {status} 100 "-" "Mozilla/5.0"'
    )


def rows(*events):
    result = FeatureExtractor().transform(events)
    return [dict(zip(FEATURES, row, strict=True)) for row in result]


@pytest.mark.parametrize(
    ("raw", "text", "double"),
    [
        ("/a?q=x%27+OR+1", "/a?q=x' OR 1", False),
        ("/a?q=%2527", "/a?q='", True),
        ("/a?q=UNION/**/SELECT", "/a?q=UNION SELECT", False),
        (r"/a?q=\x22\x5C", '/a?q="\\', False),
        ("/50%", "/50%", False),
    ],
)
def test_decode(raw, text, double):
    assert decode(raw) == (text, double)


@pytest.mark.parametrize(
    ("target", "feature"),
    [
        ("/?id=1%27%20UNION%20SELECT%20a%20FROM%20b", "sql_syntax"),
        ("/?q=%3Csvg%20onload%3Dalert(1)%3E", "script_syntax"),
        ("/?f=..%2F..%2Fetc%2Fpasswd", "traversal_syntax"),
        ("/?h=1;cat%20/etc/hosts", "shell_syntax"),
        ("/.git/config", "sensitive_path"),
    ],
)
def test_attack_syntax_is_visible(target, feature):
    attack, normal = rows(event(target), event("/search?q=blue+shoes"))
    assert attack[feature] > 0
    assert normal[feature] == 0


def test_window_counts_one_client_for_one_minute():
    result = rows(
        event(status=401, second=0),
        event(status=401, second=30),
        event(status=200, second=31, ip="192.0.2.2"),
        event(status=401, second=61),
    )
    assert [r["window_auth_failures"] for r in result] == [1, 2, 0, 2]


def test_memory_is_bounded_per_client_table(monkeypatch):
    monkeypatch.setattr(features, "MAX_CLIENTS", 3)
    extractor = FeatureExtractor()
    extractor.transform([event(ip=f"192.0.2.{i}") for i in range(10)])
    assert list(extractor._clients) == ["192.0.2.7", "192.0.2.8", "192.0.2.9"]


@pytest.mark.parametrize("filler", ["select ", "/*", "<", "../", "' ", "$(", "%25", "or a", ";"])
def test_hostile_request_is_fast(filler):
    line = event("/?q=" + (filler * 16000)[:15900].replace(" ", "+"))
    start = time.perf_counter()
    FeatureExtractor().transform([line])
    assert time.perf_counter() - start < 0.5
