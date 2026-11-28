# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r2, R2-2: once POST /documents answered 2xx the document EXISTS. file_document must
return a distinct, non-retryable 'created, unlinked' result, never an ordinary failure."""
import json

import pytest

from datev.client import DatevConnectClient
from datev.inapp import DatevService
from datev.types import DatevConfig, DatevError, HttpResponse

from test_datev_inapp import FakeClient

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")


def _svc(create_response):
    calls = []

    def tr(method, url, headers, body=None):
        calls.append((method, url.split("/v2")[-1]))
        if url.endswith("/users"):
            return HttpResponse(200, {}, json.dumps([{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]).encode())
        if url.endswith("/document-files"):
            return HttpResponse(201, {}, b'{"id":"77"}')
        if url.endswith("/documents"):
            return create_response
        return HttpResponse(404, {}, b"")
    return DatevService(DatevConnectClient(CFG, tr), my_sid=None), calls


def test_created_without_id_is_non_retryable_with_file_id():
    client = FakeClient(created_id=None, new_file_id=4711)
    client.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]
    res = DatevService(client).file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="Rechnung 1")
    assert res["ok"] is False and res["created"] is True and res["linked"] is False
    assert res["file_id"] == 4711
    assert "NICHT erneut ablegen, in DATEV prüfen" in res["error"]
    assert "provenance" not in res


def test_2xx_with_unparseable_body_is_created_unlinked():
    svc, calls = _svc(HttpResponse(201, {}, b"<html>oops</html>"))
    res = svc.file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")
    assert res["ok"] is False and res["created"] is True and res["linked"] is False
    assert res["file_id"] == 77
    assert res["http_status"] == 201
    assert "NICHT erneut ablegen, in DATEV prüfen" in res["error"]
    # no recover-by-description lookup: only users, upload, create
    assert [c for c in calls if c[0] == "GET" and "/documents" in c[1]] == []


def test_4xx_on_create_still_raises_not_created():
    svc, _ = _svc(HttpResponse(400, {}, b'{"error_description":"nope"}'))
    with pytest.raises(DatevError):
        svc.file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")


def test_2xx_error_envelope_on_create_is_a_plain_failure():
    svc, _ = _svc(HttpResponse(200, {}, b'{"error":"x","error_description":"Lizenz fehlt"}'))
    with pytest.raises(DatevError):
        svc.file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")


def test_success_path_unchanged():
    client = FakeClient()
    client.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]
    res = DatevService(client).file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")
    assert res["ok"] is True and res["provenance"]["doc_guid"] == "new-doc-guid"
