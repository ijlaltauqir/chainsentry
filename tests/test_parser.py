import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from chainsentry.parser import MAX_LINE, parse_line, parse_lines

GOOD = (
    '192.0.2.10 - frank [10/Oct/2026:13:55:36 +0500] "GET /a?b=1 HTTP/1.1" 200 2326 '
    '"https://example.test/" "Mozilla/5.0"'
)


def test_reads_every_field():
    event = parse_line(GOOD + "\n")
    assert (event.ip, event.method, event.target) == ("192.0.2.10", "GET", "/a?b=1")
    assert (event.status, event.size, event.user_agent) == (200, 2326, "Mozilla/5.0")
    assert event.time.isoformat() == "2026-10-10T13:55:36+05:00"
    assert event.raw == GOOD


def test_common_format_without_agent_and_size():
    event = parse_line('::1 - - [10/Oct/2026:13:55:36 +0000] "GET / HTTP/1.0" 304 -')
    assert (event.ip, event.size, event.user_agent) == ("::1", 0, "-")


def test_attacker_cannot_forge_fields_with_escaped_quotes():
    line = (
        r'192.0.2.1 - - [10/Oct/2026:13:55:36 +0000] "GET /?q=\" 200 1 \"x HTTP/1.1" '
        r'404 9 "-" "a\"b"'
    )
    event = parse_line(line)
    assert (event.status, event.size) == (404, 9)
    assert event.user_agent == r"a\"b"


def test_garbage_request_is_kept_for_analysis():
    event = parse_line(r'192.0.2.1 - - [10/Oct/2026:13:55:36 +0000] "\x16\x03\x01" 400 0 "-" "-"')
    assert (event.method, event.target) == ("-", r"\x16\x03\x01")


@pytest.mark.parametrize(
    "line",
    [
        "",
        "hello",
        GOOD.replace("10/Oct", "99/Oct"),
        GOOD.replace(" 200 ", " OK "),
        "x" * (MAX_LINE + 1),
    ],
)
def test_rejects_bad_lines(line):
    assert parse_line(line) is None


def test_blank_lines_are_ignored_and_bad_lines_are_counted():
    assert [e is None for e in parse_lines([GOOD, "", "  ", "broken"])] == [False, True]


@given(st.text(max_size=300))
def test_never_raises(text):
    parse_line(text)
    parse_line(f'1.1.1.1 - - [10/Oct/2026:13:55:36 +0000] "{text}" 200 1 "-" "{text}"')


@pytest.mark.parametrize("filler", ["\\", '\\"', '"', " ", "a "])
def test_hostile_line_is_fast(filler):
    line = '1.1.1.1 - - [10/Oct/2026:13:55:36 +0000] "' + filler * (MAX_LINE // len(filler) - 60)
    start = time.perf_counter()
    parse_line(line)
    assert time.perf_counter() - start < 0.5
