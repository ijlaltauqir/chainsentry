"""Turn log events into numbers a model can learn from.

Two kinds of feature: what one request looks like (its text, method and status), and what the
same client did in the last minute. The first kind catches injection attacks. The second
catches brute force and scanning, where each request on its own looks harmless.
"""

from __future__ import annotations

import math
import re
from collections import Counter, OrderedDict, deque
from collections.abc import Sequence
from urllib.parse import unquote_plus

import numpy as np

from chainsentry.parser import LogEvent

# Feature name, and how it reads in an alert.
DESCRIPTIONS = {
    "path_length": "path length",
    "query_length": "query length",
    "longest_parameter": "longest parameter value",
    "parameter_count": "number of parameters",
    "path_depth": "path depth",
    "text_entropy": "randomness of the text",
    "digit_ratio": "share of digits",
    "encoded_ratio": "share of URL-encoded text",
    "double_encoded": "URL-encoded twice",
    "quote_count": "quote characters",
    "angle_bracket_count": "angle brackets",
    "shell_symbol_count": "shell symbols",
    "sql_syntax": "SQL syntax",
    "script_syntax": "script or HTML event syntax",
    "traversal_syntax": "path traversal syntax",
    "shell_syntax": "shell command syntax",
    "sensitive_path": "asks for a sensitive file",
    "unusual_method": "unusual HTTP method",
    "is_post": "POST request",
    "client_error": "client error response",
    "auth_failure": "login or access refused",
    "server_error": "server error response",
    "response_size_log": "response size (log10)",
    "agent_length": "user agent length",
    "agent_is_tool": "known attack tool",
    "window_requests": "requests in the last minute",
    "window_error_ratio": "share of errors in the last minute",
    "window_unique_paths": "different paths in the last minute",
    "window_auth_failures": "refused logins in the last minute",
    "window_sensitive_hits": "sensitive files asked for in the last minute",
}
FEATURES = tuple(DESCRIPTIONS)

WINDOW_SECONDS = 60
MAX_CLIENTS = 50_000  # oldest clients are dropped first, so spoofed sources cannot fill memory
MAX_WINDOW = 2_000

_SQL = re.compile(
    r"\bunion\b.{0,40}\bselect\b|\bselect\b.{1,80}\bfrom\b|\b(?:or|and)\b\s*\(?['\"]?\w+['\"]?\s*[=<>]"
    r"|\b(?:sleep|benchmark|extractvalue|updatexml|pg_sleep)\s*\(|\bwaitfor\s+delay\b"
    r"|\border\s+by\s+\d|;\s*(?:drop|insert|update|delete|exec)\b|information_schema"
    r"|['\"]\s*(?:--|#|\|\|)",
    re.IGNORECASE | re.DOTALL,
)
_SCRIPT = re.compile(
    r"<\s*/?\s*(?:script|img|svg|iframe|body|object|embed|details|video)\b|\bon\w{3,20}\s*="
    r"|javascript\s*:|document\s*\.|\balert\s*[(`]|\beval\s*\(|srcdoc",
    re.IGNORECASE,
)
_TRAVERSAL = re.compile(
    r"\.\.[/\\]|\.\.;/|/etc/(?:passwd|shadow|hosts)|/proc/self|win\.ini|boot\.ini"
    r"|(?:php|file|expect|zip)://",
    re.IGNORECASE,
)
_SHELL = re.compile(
    r"[;|&`]\s*(?:id|ls|cat|whoami|uname|wget|curl|nc|ping|bash|sh|python\d?|powershell|sleep)\b"
    r"|\$\(|\$\{IFS\}|/bin/(?:ba)?sh|\bcmd(?:\.exe)?\s*/c",
    re.IGNORECASE,
)
_SENSITIVE = re.compile(
    r"/\.(?:env|git|svn|aws|ssh|htpasswd|DS_Store)|/wp-(?:login|admin|config)|/xmlrpc\.php"
    r"|phpmyadmin|/(?:server-status|actuator|phpinfo|manager/html|cgi-bin|console|solr|jenkins)"
    r"|\.(?:bak|sql|old|swp|tar\.gz|zip)$",
    re.IGNORECASE,
)
_TOOLS = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|ffuf|wpscan|hydra|nuclei|acunetix",
    re.IGNORECASE,
)
_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_LOG_ESCAPE = re.compile(r"\\x([0-9A-Fa-f]{2})")  # nginx and Apache log a quote as \x22
_COMMON_METHODS = frozenset({"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"})


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())


def _hits(pattern: re.Pattern[str], text: str) -> float:
    return float(min(len(pattern.findall(text)), 5))


def decode(target: str) -> tuple[str, bool]:
    """Undo log escapes and up to three layers of URL encoding.

    Also reports whether the target was encoded more than once, which browsers never do.
    """
    layers = 0
    text = _LOG_ESCAPE.sub(lambda m: chr(int(m[1], 16)), target).replace('\\"', '"')
    while layers < 3 and "%" in text:
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text, layers = decoded, layers + 1
    if layers == 0:
        text = unquote_plus(text)
    # SQL comments are a common way to split keywords: UN/**/ION, UNION/**/SELECT.
    return _COMMENT.sub(" ", text), layers > 1


class FeatureExtractor:
    """Keeps a one-minute history per client. Feed it events in time order."""

    def __init__(self) -> None:
        self._clients: OrderedDict[str, deque[tuple[float, bool, bool, bool, str]]] = OrderedDict()

    def transform(self, events: Sequence[LogEvent]) -> np.ndarray:
        rows = np.empty((len(events), len(FEATURES)), dtype=np.float64)
        for i, event in enumerate(events):
            rows[i] = self._row(event)
        return rows

    def _row(self, event: LogEvent) -> list[float]:
        target = event.target
        path, _, query = target.partition("?")
        text, double = decode(target)
        params = query.split("&") if query else []
        longest = max((len(p.partition("=")[2]) for p in params), default=0)
        client_error = 400 <= event.status < 500
        auth_failure = event.status in (401, 403)
        sensitive = bool(_SENSITIVE.search(path))

        now = event.time.timestamp()
        window = self._clients.setdefault(event.ip, deque(maxlen=MAX_WINDOW))
        self._clients.move_to_end(event.ip)
        if len(self._clients) > MAX_CLIENTS:
            self._clients.popitem(last=False)
        window.append((now, client_error, auth_failure, sensitive, path))
        while window and window[0][0] < now - WINDOW_SECONDS:
            window.popleft()
        seen = len(window) or 1

        return [
            float(min(len(path), 500)),
            float(min(len(query), 2000)),
            float(min(longest, 2000)),
            float(min(len(params), 30)),
            float(min(path.count("/"), 20)),
            _entropy(text),
            sum(c.isdigit() for c in text) / (len(text) or 1),
            target.count("%") * 3 / (len(target) or 1),
            float(double),
            float(min(text.count("'") + text.count('"'), 10)),
            float(min(text.count("<") + text.count(">"), 10)),
            float(min(sum(text.count(c) for c in ";|`$"), 10)),
            _hits(_SQL, text),
            _hits(_SCRIPT, text),
            _hits(_TRAVERSAL, text),
            _hits(_SHELL, text),
            float(sensitive),
            float(event.method not in _COMMON_METHODS),
            float(event.method == "POST"),
            float(client_error),
            float(auth_failure),
            float(event.status >= 500),
            math.log10(event.size + 1),
            float(min(len(event.user_agent), 300)),
            float(bool(_TOOLS.search(event.user_agent))),
            float(len(window)),
            sum(e[1] for e in window) / seen,
            float(len({e[4] for e in window})),
            float(sum(e[2] for e in window)),
            float(sum(e[3] for e in window)),
        ]
