# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Core types for the DATEVconnect DMS v2 connector: config, an injected transport,
errors, and the program-type helper. HTTP is injected so the client is unit-testable
without a live DATEVconnect."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional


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
