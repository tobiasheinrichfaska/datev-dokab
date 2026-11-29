# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""DATEVconnect Dokumentenablage (DMS v2) connector (package ``datev-dokab``).

A small, UI-free, injected-transport client + orchestration (``DatevService``) to read /
create / write back documents in the local DATEVconnect API. ``DatevService`` (also at
``datev.inapp.DatevService``) is the exported orchestration entry point. The package is headless, has no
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
    program_keeps_revisions,
)
from .client import DatevConnectClient
from .inapp import DatevService

__all__ = [
    "DatevConfig",
    "DatevError",
    "DatevAuthError",
    "DatevLicenseError",
    "program_keeps_revisions",
    "DatevConnectClient",
    "DatevService",
]
