# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 12, R12-2: one deterministic assertion per real survivor of the
round-12 mutation run (130 AST mutants, 29 survived, 12 real).

Equivalent survivors, justified (not pinned as behaviour): log/diag text and the ``cc`` and/or in
``_is_my_checkout`` (diag only) · error-message-only constants (config, client, inapp, endpoints) ·
``int(m.group(1)) <= 23`` (``fromisoformat`` rejects 24) · ``<= 65535`` -> 65536 (``p.port`` already raises) ·
whoami ``/user`` (Windows-only branch) · ``rstrip("/")`` -> ``rstrip("/X")`` in ``list_users``."""
import pytest

from datev import inapp
from datev.client import DatevConnectClient
from datev.config import resolve_auth_mode
from datev.inapp import DatevService, build_create_payload
from datev.types import DatevConfig, HttpResponse

from test_datev_inapp import FakeClient

GUID = "0a0a0a01-0000-4000-8000-000000000001"
GUID2 = "0b0b0b0b-0000-4000-8000-0000000000ee"
BASE = "https://h/datev/api/dms/v2"


def _spy(status=200, body=b"{}"):
    calls = []

    def tr(method, url, hdrs, b=None):
        calls.append((method, url, dict(hdrs)))
        return HttpResponse(status, {}, body)
    return DatevConnectClient(DatevConfig(BASE), tr), calls


# ===================================== R12-2: mutation survivors =====================================
def test_build_create_payload_carries_the_description():
    p = build_create_payload(file_id=1, client_guid=GUID, description="Rechnung 42", user_guid=GUID2)
    assert p["description"] == "Rechnung 42"


class _RereadFails(FakeClient):
    def get_document(self, doc_id):
        raise OSError("server weg")


@pytest.mark.parametrize("who", ["get_document", "get_document_file"])
def test_writeback_reread_failure_is_a_verdict_not_none(who):
    client = _RereadFails() if who == "get_document" else FakeClient(document={"change_date_time": "t"})
    if who == "get_document_file":
        def boom(file_id):
            raise OSError("datei weg")
        client.get_document_file = boom
    prov = {"doc_guid": GUID, "file_id": 5, "structure_item_id": 7}
    base = {"open_change_dt": "t", "opened_sha256": "x"}
    res = DatevService(client).writeback(prov, base, b"%PDF edited")
    assert res is not None and res["ok"] is False and res["verdict"] == "error"
    assert "weg" in res["error"]
    assert client.puts == [] and client.uploaded == []


def test_list_document_states_calls_the_documentstates_endpoint():
    client, calls = _spy(body=b'[{"id": 1}]')
    assert client.list_document_states() == [{"id": 1}]
    assert calls[0][0] == "GET" and calls[0][1] == BASE + "/documentstates"


@pytest.mark.parametrize("auth", ["sso", "SSO", " sso"[1:]])
def test_an_explicit_sso_beats_a_configured_user(auth):
    assert resolve_auth_mode({"auth": auth, "user": "someone"}) == "sso"
    assert resolve_auth_mode({"auth": "basic"}) == "basic"
    assert resolve_auth_mode({"user": "someone"}) == "basic"
    assert resolve_auth_mode({}) == "sso"


def test_file_document_defaults_are_domain_1_and_beleg_pdf():
    client = FakeClient(created_id=GUID)
    res = DatevService(client).file_document(b"%PDF x", client_guid=GUID, description="d",
                                             user_guid=GUID2)
    payload = client.creates[0]
    assert payload["domain"] == {"id": 1}
    assert payload["structure_items"][0]["name"] == "beleg.pdf"
    assert res["ok"] is True and res["provenance"]["source_name"] == "beleg.pdf"


def test_service_list_clients_reads_the_clients_envelope():
    class Env(FakeClient):
        def list_clients(self):
            return {"clients": [{"id": "g-2", "number": "2", "name": "B"},
                                {"id": "g-1", "number": "1", "name": "A"}]}
    rows = DatevService(Env()).list_clients()
    assert [r["guid"] for r in rows] == ["g-1", "g-2"]


def test_get_document_file_url_and_accept():
    client, calls = _spy(body=b"%PDF")
    assert client.get_document_file(77) == b"%PDF"
    assert calls[0][1] == BASE + "/document-files/77"
    assert calls[0][2]["Accept"] == "application/octet-stream"


def test_list_structure_items_url():
    client, calls = _spy(body=b"[]")
    client.list_structure_items(GUID)
    assert calls[0][1] == f"{BASE}/documents/{GUID}/structure-items"


def test_json_calls_ask_for_application_json():
    client, calls = _spy(body=b'{"feature": "DokAb"}')
    client.get_info()
    assert calls[0][2]["Accept"] == "application/json"


def test_created_unlinked_carries_the_http_status():
    class NoId(FakeClient):
        def create_document(self, payload):
            return {"http_status": 201}
    res = DatevService(NoId()).file_document(b"%PDF x", client_guid=GUID, description="d",
                                             user_guid=GUID2)
    assert res["ok"] is False and res["created"] is True and res["linked"] is False
    assert res["http_status"] == 201


def test_capture_provenance_always_has_the_partner_key_even_when_the_server_read_fails():
    class Down(FakeClient):
        def get_document(self, doc_id):
            raise OSError("down")
    path = rf"C:\x\{GUID}\123"
    prov, base = DatevService(Down()).capture_provenance(path, b"%PDF")
    assert prov is not None and "correspondence_partner_guid" in prov
    assert prov["correspondence_partner_guid"] is None
    assert inapp.sha256(b"%PDF") == base["opened_sha256"]
