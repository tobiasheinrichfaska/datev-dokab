# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 10 (R10-5): odd server ``document_file_id`` strings take the clean path in ``capture_provenance``
(no ValueError from ``int()``, no misleading "resolve failed" traceback, the ``resolved:`` breadcrumb stays)."""
import logging

import pytest

from datev import inapp
from datev.inapp import DatevService
from test_datev_inapp import FakeClient

GUID = "0a0a0a01-0000-4000-8000-000000000001"


# --- R10-5: odd server document_file_id shapes take the clean path, not the exception path ---------
@pytest.mark.parametrize("dfid", ["--5", "9" * 5000, "-" + "9" * 5000, "1e5", "5 5", "", "-", "٣٤"])
def test_odd_server_file_id_strings_keep_the_path_id_without_a_traceback(dfid, monkeypatch, caplog):
    client = FakeClient(document={"change_date_time": "t0", "checked_out": False},
                        structure_items=[{"id": "77", "document_file_id": dfid}])
    crumbs = []
    monkeypatch.setattr(inapp, "diag", crumbs.append)
    with caplog.at_level(logging.DEBUG, logger=inapp.logger.name):
        prov, _ = DatevService(client).capture_provenance(rf"C:\T\{GUID}\123.pdf", b"%PDF")
    assert prov["file_id"] == 123 and prov["structure_item_id"] == "77"
    assert not [r for r in caplog.records if r.exc_info or "resolve failed" in r.getMessage()]
    assert any("resolved:" in c for c in crumbs)     # the breadcrumb is no longer skipped


@pytest.mark.parametrize("dfid,expected", [("9085600", 9085600), (" 9085600 ", 9085600), (9085600, 9085600),
                                           ("-5", 123), ("0", 123), ("9" * 25, 123)])
def test_numeric_server_file_ids_are_range_checked(dfid, expected):
    client = FakeClient(document={"change_date_time": "t0", "checked_out": False},
                        structure_items=[{"id": "77", "document_file_id": dfid}])
    prov, _ = DatevService(client).capture_provenance(rf"C:\T\{GUID}\123.pdf", b"%PDF")
    assert prov["file_id"] == expected

