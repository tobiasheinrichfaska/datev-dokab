# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Every ``verdict`` value ``DatevService.writeback`` can return, as public constants (R22-7), so a host
compares ``res["verdict"] == verdicts.MAYBE_WRITTEN`` instead of a bare string literal. The values are the
wire strings and never change. The first group is decided by the pure guard (``datev.writeback``)."""
from .writeback import (CHECKED_OUT_SELF, CONFLICT_CHANGED, CONFLICT_CONTENT, DECLINED, LOCKED, OK)

ERROR = "error"                          # input / server error; nothing written unless the result carries new_file_id
BACKUP_FAILED = "backup_failed"          # the requested local backup could not be written; nothing was uploaded
NO_STRUCTURE_ITEM = "no_structure_item"  # provenance has no structure item (PUT handle); nothing written
FILE_CHANGED = "file_changed"            # the structure item no longer points at the opened file; nothing written
MAYBE_WRITTEN = "maybe_written"          # the PUT may have been applied (timeout / 5xx): check in DATEV, never retry

BUSY = "busy"                            # (R23-1) another write-back of the same document holds the lock and ``lock_timeout`` ran out; the server was not touched

ALL_VERDICTS = frozenset({OK, DECLINED, LOCKED, CHECKED_OUT_SELF, CONFLICT_CHANGED, CONFLICT_CONTENT,
                          ERROR, BACKUP_FAILED, NO_STRUCTURE_ITEM, FILE_CHANGED, MAYBE_WRITTEN, BUSY})

__all__ = ["OK", "DECLINED", "LOCKED", "CHECKED_OUT_SELF", "CONFLICT_CHANGED", "CONFLICT_CONTENT", "ERROR",
           "BACKUP_FAILED", "NO_STRUCTURE_ITEM", "FILE_CHANGED", "MAYBE_WRITTEN", "BUSY", "ALL_VERDICTS"]
