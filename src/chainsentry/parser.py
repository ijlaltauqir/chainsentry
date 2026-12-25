"""Parse web server access logs in the Combined Log Format (the nginx and Apache default)."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime

# Attackers control the request, referer and user agent. Quotes inside them arrive escaped
# (\" or \x22), so each quoted field accepts either an escaped pair or any other character.
# The two options never overlap, which keeps matching linear on hostile input.
_QUOTED = r'"((?:[^"\\]|\\.)*)"'
_LINE = re.compile(
    r"^(\S+) \S+ (?:\S+|.+?) \[([^\]]+)\] " + _QUOTED + r" (\d{3}) (\d+|-)"
    r"(?: " + _QUOTED + " " + _QUOTED + r")?"
)
_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
MAX_LINE = 16_384


@dataclass(frozen=True, slots=True)
class LogEvent:
    ip: str
    time: datetime
    method: str
    target: str  # path plus query string, exactly as logged
    status: int
    size: int
    user_agent: str
    raw: str


def parse_line(line: str) -> LogEvent | None:
    """Return the parsed event, or None if the line is not a valid access log entry."""
    line = line.rstrip("\r\n")
    if len(line) > MAX_LINE:
        return None
    match = _LINE.match(line)
    if match is None:
        return None
    ip, when, request, status, size, _referer, agent = match.groups()
    try:
        time = datetime.strptime(when, _TIME_FORMAT)
    except ValueError:
        return None
    # "GET /path HTTP/1.1" normally. Scanners also send garbage, which is kept as the target.
    parts = request.split(" ")
    if len(parts) >= 3 and parts[-1].startswith("HTTP/"):
        method, target = parts[0], " ".join(parts[1:-1])
    else:
        method, target = "-", request
    return LogEvent(
        ip=ip,
        time=time,
        method=method,
        target=target,
        status=int(status),
        size=0 if size == "-" else int(size),
        user_agent=agent or "-",
        raw=line,
    )


def parse_lines(lines: Iterable[str]) -> Iterator[LogEvent | None]:
    """Yield one result per non-blank line, None for the lines that could not be parsed."""
    for line in lines:
        if line.strip():
            yield parse_line(line)
