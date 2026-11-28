# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 6 (R6-2, R6-3): caller-supplied ids are validated BEFORE the upload (no orphan file),
and a valid ``Location`` survives an unparseable create body."""
import pytest

from datev.client import DatevConnectClient
from datev.inapp import DatevService
from datev.types import DatevConfig, DatevError, DatevUnparseableResponse, HttpResponse

from test_datev_inapp import FakeClient

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")
NEW = "0a0a0a01-0000-4000-8000-0000000000aa"
LOC = f"https://h:1/datev/api/dms/v2/documents/{NEW}"


@pytest.mark.parametrize("kw", [
    {"folder_id": "abc"}, {"register_id": "x"}, {"domain_id": None}, {"domain_id": "x"},
    {"folder_id": [1]},
])
def test_bad_ids_are_rejected_before_the_upload(kw):
    client = FakeClient()
    client.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]
    with pytest.raises(DatevError):
        DatevService(client).file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d", **kw)
    assert client.uploaded == [] and client.creates == []     # no orphan file, no create


def test_valid_ids_still_upload_and_create():
    client = FakeClient()
    client.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]
    res = DatevService(client).file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d",
                                             folder_id="177", register_id=461, domain_id="1")
    assert res["ok"] and client.uploaded == [b"%PDF"]
    # the payload carries the REAL file id, not the validation dummy
    assert client.creates[0]["structure_items"][0]["document_file_id"] == client.new_file_id


def _create(body, headers):
    c = DatevConnectClient(CFG, lambda m, u, h, b=None: HttpResponse(201, headers, body))
    return c.create_document({})


@pytest.mark.parametrize("body", [b"<html>oops</html>", b'{"id":"0a0a', b"\xff\xfe junk"])
def test_unparseable_body_keeps_a_valid_location(body):
    res = _create(body, {"location": LOC})
    assert res["id"] == NEW and res["location"] == LOC and res["http_status"] == 201


@pytest.mark.parametrize("headers", [{}, {"location": "https://h:1/datev/api/dms/v2/documents"},
                                     {"location": "https://h:1/x/12345"}])
def test_unparseable_body_without_a_guid_location_still_raises(headers):
    with pytest.raises(DatevUnparseableResponse):
        _create(b"<html>", headers)


def test_file_document_links_when_body_is_garbage_but_location_names_the_document():
    def tr(method, url, headers, body=None):
        if url.endswith("/users"):
            return HttpResponse(200, {}, b'[{"id":"0b0b0b0b-0000-4000-8000-000000000001","active":true}]')
        if url.endswith("/document-files"):
            return HttpResponse(201, {}, b'{"id":"77"}')
        if url.endswith("/documents"):
            return HttpResponse(201, {"location": LOC}, b"<html>")
        return HttpResponse(404, {}, b"")
    res = DatevService(DatevConnectClient(CFG, tr)).file_document(
        b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")
    assert res["ok"] is True and res["provenance"]["doc_guid"] == NEW
