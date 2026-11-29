# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 6 (R6-1, R6-11): error bodies. A deeply nested JSON error body must not escape as a
raw RecursionError (reads, uploads, creates, and the write-back PUT classification), and an error
MESSAGE never carries more than ~500 characters of a (possibly huge) body."""
import pytest

from datev.client import DatevConnectClient, _error_from_body
from datev.inapp import DatevService
from datev.types import (DatevConfig, DatevError, DatevLicenseError, DatevMaybeCreated,
                         HttpResponse)

from test_datev_inapp import _connected

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")
DEEP = b"[" * 200000


def _client(status, body=DEEP):
    return DatevConnectClient(CFG, lambda m, u, h, b=None: HttpResponse(status, {}, body))


@pytest.mark.parametrize("status", [400, 404, 500, 503])
def test_deep_error_body_is_a_datev_error_not_recursion_error(status):
    c = _client(status)
    for call in (c.get_info, lambda: c.delete_document("x"),
                 lambda: c.upload_document_file(b"%PDF")):
        with pytest.raises(DatevError) as ei:
            call()
        assert ei.value.status == status
        assert not isinstance(ei.value, RecursionError)


def test_error_message_is_capped_but_body_is_kept_whole():
    big = "x" * 200000
    err = _error_from_body(big, 500, "info")
    assert len(str(err)) <= 510 and err.body == big
    err = _error_from_body('{"error": "' + big + '"}', 500, "info")
    assert len(str(err)) <= 510 and len(err.body) > 200000


def test_short_error_text_is_not_touched_and_license_hint_survives_the_cap():
    assert str(_error_from_body("kaputt", 500, "info")) == "kaputt"
    exactly = "y" * 500
    assert str(_error_from_body(exactly, 500, "info")) == exactly      # boundary: not truncated
    err = _error_from_body("Lizenz fehlt " + "z" * 5000, 403, "info")
    assert isinstance(err, DatevLicenseError) and len(str(err)) <= 510
    # a hint beyond the cap still classifies (the check runs on the full text)
    err = _error_from_body("a" * 600 + " 63218", 403, "info")
    assert isinstance(err, DatevLicenseError)


def test_create_document_400_with_deep_body_is_a_plain_error_not_maybe_created():
    c = _client(400)
    with pytest.raises(DatevError) as ei:
        c.create_document({})
    assert not isinstance(ei.value, DatevMaybeCreated) and ei.value.status == 400


def test_create_document_503_with_deep_body_is_maybe_created():
    with pytest.raises(DatevMaybeCreated):
        _client(503).create_document({})


def test_writeback_put_503_deep_body_is_maybe_written(tmp_path):
    client, prov, baseline = _connected()
    real = _client(503)
    client.update_structure_item = lambda *a, **k: real.update_structure_item(*a, **k)
    res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=str(tmp_path))
    assert res["ok"] is False and res["verdict"] == "maybe_written"
    assert res["new_file_id"] == client.new_file_id
    assert len(res["detail"]) <= 510                      # the body does not travel into the result


def test_writeback_put_recursion_error_is_maybe_written(tmp_path):
    client, prov, baseline = _connected()

    def boom(*a, **k):
        raise RecursionError("maximum recursion depth exceeded")
    client.update_structure_item = boom
    res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=str(tmp_path))
    assert res["verdict"] == "maybe_written"


def test_writeback_put_programming_error_stays_error(tmp_path):
    # NOT every Exception: a TypeError/ValueError is a caller bug, not "the PUT may have left"
    for exc in (TypeError("bug"), ValueError("bug"), KeyError("bug")):
        client, prov, baseline = _connected()

        def boom(*a, _e=exc, **k):
            raise _e
        client.update_structure_item = boom
        res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=str(tmp_path))
        assert res["verdict"] == "error"
