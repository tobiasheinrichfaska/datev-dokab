# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Core types for the DATEVconnect DMS v2 connector: config, an injected transport,
errors, and the program-type helper. HTTP is injected so the client is unit-testable
without a live DATEVconnect."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Optional


# One definition of the two id shapes used across the package (R23-4): a GUID (document / client / user ids)
# and an ASCII-numeric id string (int()-coercible by the client; ASCII digits only, at most 19 of them).
GUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
NUM_ID_RE = re.compile(r"[0-9]{1,19}")

# Control-character patterns (R23-7). They look alike but guard DIFFERENT sinks, so they are deliberately NOT merged:
#   types._CONTROL         C0 (0x00-0x1f) + DEL + C1 (0x7f-0x9f) + U+2028/2029. Text going INTO messages / logs /
#                          UIs (``clean_text``): every match is replaced by a visible escape; CR/LF are handled first.
#   client._BAD_LOCATION   like _CONTROL PLUS the space (0x20): a ``Location`` header is returned only if it has no
#                          control character and no whitespace at all.
#   client._CTRL_LOCATION  like _BAD_LOCATION but WITHOUT the space: id recovery tolerates a space in the header
#                          (the last segment is still checked against the GUID gate), never a control character.
#   transport._BAD_VALUE   0x00-0x08, 0x0a-0x1f, 0x7f: a header VALUE sent to curl/urllib. A TAB (0x09) is legal
#                          there; the C1 range is not tested (latin-1 header bytes are checked separately).
#   transport._BAD_URL     0x00-0x20 + 0x7f: a URL cannot hold whitespace (incl. the space) or any control char.
#   transport._BAD_PATH    NUL / CR / LF only: a file name for curl's ``-o`` / ``--data-binary @`` may legally hold
#                          other characters, but these three can never be part of one.
#   config.validate_base_url (``ord(c) < 32 or == 127``): C0 + DEL, no space test (spaces are rejected by the
#                          host-label / port rules of the same policy, with a better message).
@dataclass
class DatevConfig:
    base_url: str                       # e.g. https://localhost:58452/datev/api/dms/v2
    username: Optional[str] = None      # HTTP Basic UPN (user@domain); None ⇒ no Basic header
    password: Optional[str] = field(default=None, repr=False)   # never in repr()/str()/logs
    allow_self_signed: bool = False     # tolerate DATEVconnect's self-signed localhost cert


@dataclass
class HttpResponse:
    status: int
    headers: dict = field(default_factory=dict)
    body: bytes = b""                   # raw bytes (binary-safe; text decoded by the caller)


# One HTTP exchange: (method, url, headers, body) -> HttpResponse. Injected; tests pass a fake.
Transport = Callable[[str, str, dict, Optional[bytes]], HttpResponse]


class DatevError(Exception):
    def __init__(self, message: str, status: Optional[int] = None, body: Optional[str] = None):
        super().__init__(message)
        self.status = status
        self.body = body


class DatevAuthError(DatevError):
    """A 401 from DATEVconnect (bad/missing credentials)."""


class DatevUnparseableResponse(DatevError):
    """A response whose body could not be parsed (e.g. a 2xx with HTML/invalid JSON). The
    status tells whether the server acted: for a 2xx the request may have taken effect."""


class DatevMaybeCreated(DatevError):
    """A POST that may have created a DATEV document failed AFTER the request left (timeout,
    transport failure, 5xx): the outcome is unknown, the document may exist. Never retry blindly."""


class DatevNotSent(DatevError):
    """A request failed BEFORE it was sent (curl could not connect / resolve / complete the TLS
    handshake, curl.exe missing, temp-file error). Nothing reached the server, so a retry is safe
    and ``create_document`` re-raises it as a plain error (never ``DatevMaybeCreated``). Status is
    always ``None``."""

    def __init__(self, message: str, status: Optional[int] = None, body: Optional[str] = None):
        super().__init__(message, None, body)


class DatevResponseTooLarge(DatevError):
    """A response body exceeded the transport's size cap (``max_response_bytes``). The request HAS left and the
    server answered, so for a write this is "outcome unknown", exactly like a timeout: the status is always
    ``None`` (never a 2xx that would read as "refused, nothing happened"), it is not a ``DatevNotSent``, and
    ``create_document`` / ``writeback`` map it to ``maybe_created`` / ``maybe_written`` - a successful write is
    never reported as "not sent". ``with_get_retry`` does not retry it (a hostile server would only repeat it)."""

    def __init__(self, message: str, status: Optional[int] = None, body: Optional[str] = None):
        super().__init__(message, None, body)


class DatevLicenseError(DatevError):
    """DATEVconnect reports a missing component license (e.g. Dokumentenmanagement,
    product 63218): auth worked but the feature is not licensed on this install."""


def program_keeps_revisions(feature: Optional[str]) -> bool:
    """Whether a file exchange is RETAINED as a revision for this program type
    (``GET /info`` → ``feature``). DokAB overwrites with no history; DokAbRev and DMS
    keep revisions. Decides whether 'update itself' is destructive on this install."""
    return (feature or "").strip().lower() in ("dokabrev", "dms")


def shown(value, limit: int = 40) -> str:
    """The text of an INVALID value as it goes into an error message: ``repr`` of its first ``limit``
    characters. Never raises (R11-1): ``str()`` of an int with more than 4300 digits raises a raw
    ``ValueError`` (``sys.int_info.default_max_str_digits``), and an object's own ``__str__`` may raise
    anything, but a caller's bad value must always surface as a ``DatevError``."""
    try:
        text = str(value)[:limit]
    except Exception:
        kind = type(value).__name__
        try:
            bits = int.bit_length(value) if isinstance(value, int) else None
        except Exception:
            bits = None
        text = f"<{kind} with {bits} bits>" if bits is not None else f"<{kind}>"
    return repr(text)


_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_NEWLINE = re.compile("\r\n|\r|\n")


def clean_text(value) -> str:
    """Server-derived text (``error_description``, curl stderr, ``str(exception)``) made safe to put into a message,
    a UI or a log: CR, LF and CRLF each become ONE space (R22-5: readable multi-line text, no forged log lines);
    every other C0/C1 control character (incl. ESC, NUL, U+0085) and U+2028/2029 becomes a visible
    ``\\xNN`` / ``\\uNNNN`` escape (a TAB becomes a space), so the text cannot forge terminal sequences.
    Never raises; non-strings go through ``str()`` first."""
    try:
        text = value if isinstance(value, str) else str(value)
    except Exception:
        text = f"<{type(value).__name__}>"

    text = _NEWLINE.sub(" ", text)

    def esc(m):
        c = ord(m.group())
        if c == 9:
            return " "
        return f"\\x{c:02x}" if c <= 0xff else f"\\u{c:04x}"
    return _CONTROL.sub(esc, text)
