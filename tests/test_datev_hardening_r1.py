# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r1 hardening: client response checks (D-2, D-8, D-10), id validation (D-9, D-10),
file_document without id (D-6), str/int id compare (D-5), ownership guards (D-11, D-12)."""
import json

import pytest

from datev.client import DatevConnectClient
from datev.inapp import DatevService, resolve_structure_item, structure_item_id_for_file
from datev.provenance import parse_checkout_path
from datev.types import DatevConfig, DatevError, HttpResponse
from datev.writeback import valid_provenance

from test_datev_inapp import FakeClient

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")
GUID = "0a0a0a01-0000-4000-8000-000000000001"


def _client(status, body=b"", headers=None):
    return DatevConnectClient(
        CFG, lambda m, u, h, b=None: HttpResponse(status, headers or {}, body))


# --- D-2 ---------------------------------------------------------------------
@pytest.mark.parametrize("call", [
    lambda c: c.update_structure_item(GUID, 1, 2),
    lambda c: c.delete_document(GUID),
])
def test_2xx_error_envelope_is_a_failure(call):
    body = json.dumps({"error": "x", "error_description": "Lizenz fehlt"}).encode()
    with pytest.raises(DatevError):
        call(_client(200, body))


@pytest.mark.parametrize("call", [
    lambda c: c.update_structure_item(GUID, 1, 2),
    lambda c: c.delete_document(GUID),
    lambda c: c.get_document_raw(GUID),
    lambda c: c.get_document_file(5),
])
def test_3xx_is_a_failure(call):
    with pytest.raises(DatevError):
        call(_client(302, b"", {"location": "https://elsewhere/"}))


def test_204_empty_update_and_delete_still_succeed():
    assert _client(204).update_structure_item(GUID, 1, 2)["http_status"] == 204
    assert _client(204).delete_document(GUID)["http_status"] == 204
    assert _client(200, b'{"id": 1}').update_structure_item(GUID, 1, 2)["http_status"] == 200


# --- D-8 ---------------------------------------------------------------------
@pytest.mark.parametrize("obj", [{"error": {"a": 1}}, {"error_description": 5},
                                 {"error": ["x"], "error_description": None}])
def test_non_string_error_fields_give_datev_error(obj):
    with pytest.raises(DatevError):
        _client(400, json.dumps(obj).encode()).get_info()
    with pytest.raises(DatevError):
        _client(200, json.dumps(obj).encode()).get_info()


# --- D-9 / D-10 --------------------------------------------------------------
def test_trailing_newline_guid_is_not_valid_provenance():
    assert valid_provenance({"doc_guid": GUID, "file_id": 1})
    assert not valid_provenance({"doc_guid": GUID + "\n", "file_id": 1})
    assert not valid_provenance({"doc_guid": GUID, "file_id": 1, "structure_item_id": "12\n"})


def test_non_ascii_digits_do_not_crash_checkout_parsing():
    assert parse_checkout_path(f"C:\\x\\{GUID}\\\u00b2") == {}
    assert parse_checkout_path(f"C:\\x\\{GUID}\\12.pdf") == {"doc_guid": GUID, "file_id": 12}


def test_upload_with_non_ascii_digit_id_raises_datev_error():
    c = _client(200, json.dumps({"id": "\u00b2"}).encode())
    with pytest.raises(DatevError):      # r2 R2-5: rejected, no longer passed through
        c.upload_document_file(b"%PDF")
    assert _client(200, b'{"id": "42"}').upload_document_file(b"x") == 42


# --- D-6 ---------------------------------------------------------------------
def test_file_document_without_created_id_is_not_ok():
    client = FakeClient(created_id=None)
    client.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]
    res = DatevService(client).file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")
    assert res["ok"] is False
    assert res.get("created") is True
    assert res["error"]


# --- D-5 ---------------------------------------------------------------------
def test_structure_item_lookup_compares_ids_as_strings_and_ints():
    items = [{"id": "9", "document_file_id": "55"}, {"id": "10", "document_file_id": 56}]
    assert structure_item_id_for_file(items, 55) == "9"
    assert structure_item_id_for_file(items, "56") == "10"
    assert resolve_structure_item(items, 56)["id"] == "10"
    assert resolve_structure_item(items, "55")["id"] == "9"
    assert structure_item_id_for_file(items, 57) is None
