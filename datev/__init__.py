# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""DATEVconnect Dokumentenablage (DMS v2) connector (package ``datev-dokab``).

A small, UI-free, injected-transport client + orchestration (``DatevService``) to read /
create / write back documents in the local DATEVconnect API. The package is headless, has no
UI and no dependencies beyond the standard library (Windows + ``curl.exe`` for the SSO
transport).

The program type (``DokAB`` / ``DokAbRev`` / ``DMS``, from ``GET /info``) decides whether
a file exchange is overwritten (DokAB) or kept as a revision (DokAbRev/DMS).
"""

from .types import (
    DatevConfig,
    DatevError,
    DatevAuthError,
    DatevLicenseError,
    DatevMaybeCreated,
    DatevNotSent,
    DatevResponseTooLarge,
    DatevUnparseableResponse,
    program_keeps_revisions,
)
from .client import DatevConnectClient
from .inapp import DatevService
from . import verdicts
from .verdicts import (
    ALL_VERDICTS,
    BACKUP_FAILED as VERDICT_BACKUP_FAILED,
    BUSY as VERDICT_BUSY,
    CHECKED_OUT_SELF as VERDICT_CHECKED_OUT_SELF,
    CONFLICT_CHANGED as VERDICT_CONFLICT_CHANGED,
    CONFLICT_CONTENT as VERDICT_CONFLICT_CONTENT,
    DECLINED as VERDICT_DECLINED,
    ERROR as VERDICT_ERROR,
    FILE_CHANGED as VERDICT_FILE_CHANGED,
    LOCKED as VERDICT_LOCKED,
    MAYBE_WRITTEN as VERDICT_MAYBE_WRITTEN,
    NO_STRUCTURE_ITEM as VERDICT_NO_STRUCTURE_ITEM,
    OK as VERDICT_OK,
)

__all__ = [
    "DatevConfig",
    "DatevError",
    "DatevAuthError",
    "DatevLicenseError",
    "DatevMaybeCreated",
    "DatevNotSent",
    "DatevResponseTooLarge",
    "DatevUnparseableResponse",
    "program_keeps_revisions",
    "DatevConnectClient",
    "DatevService",
    "verdicts",
    "ALL_VERDICTS",
    "VERDICT_OK",
    "VERDICT_DECLINED",
    "VERDICT_LOCKED",
    "VERDICT_CHECKED_OUT_SELF",
    "VERDICT_CONFLICT_CHANGED",
    "VERDICT_CONFLICT_CONTENT",
    "VERDICT_ERROR",
    "VERDICT_BACKUP_FAILED",
    "VERDICT_NO_STRUCTURE_ITEM",
    "VERDICT_FILE_CHANGED",
    "VERDICT_MAYBE_WRITTEN",
    "VERDICT_BUSY",
]
