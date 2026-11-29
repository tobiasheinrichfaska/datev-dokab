# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 14, R14-3: one deterministic assertion per real survivor of the round-14 mutation run
(170 AST mutants, 29 survived, 13 real; each test was shown to kill its mutation in a copy).

Equivalent survivors, justified (not pinned as behaviour; 16): minute/second ``<= 59`` -> 60 (``fromisoformat``
rejects minute/second 60 on 3.12-3.14) and hour ``<= 23`` -> 24 (rejected by ``fromisoformat`` on 3.13; on 3.14 the
existing ``T24:00:00`` test kills it) in ``_checked_date`` · the diag-only duplicate of the ownership comparison in
``_is_my_checkout``'s log line (the real decision is the returned value) · ``DatevConnectClient`` ``accept`` kwarg
(its default is the same value) · ``config`` ``rsplit("@", 1)[-1]`` index (a netloc without '@' there: ``[0] ==
[-1]``) · an extra alphanumeric-equivalent char in the hostname check (alnum already allows it) · ``split(..., 1)``
-> ``2`` in the Location id (same first element) · the ``mkstemp`` prefix (the leak tests glob ``datevprobe_*``; the
mutant removes its files just as well) · log text (config 71/80) · message text of ``endpoints`` and of one config
message."""
import os
import subprocess

import pytest

from datev import inapp, transport
from datev.client import DatevConnectClient
from datev.inapp import DatevService, _same_id, build_create_payload
from datev.transport import make_curl_sso_transport, parse_header_dump
from datev.types import DatevConfig, DatevError, DatevUnparseableResponse, HttpResponse

import test_datev_r4 as r4
from test_datev_inapp import FakeClient

GUID = "0a0a0a01-0000-4000-8000-000000000001"
GUID2 = "0b0b0b0b-0000-4000-8000-0000000000ee"
BASE = "https://h/datev/api/dms/v2"


def _client(status=200, body=b"[]", headers=None):
    calls = []

    def tr(method, url, hdrs, b=None):
        calls.append((method, url, dict(hdrs)))
        return HttpResponse(status, dict(headers or {}), body)
    return DatevConnectClient(DatevConfig(BASE), tr), calls


def test_a_server_document_file_id_of_one_is_adopted():                                    # (a)
    client = FakeClient(document={"change_date_time": "t", "checked_out": False},
                        structure_items=[{"id": "5", "document_file_id": 1}])
    prov, _ = DatevService(client).capture_provenance(rf"C:\Temp\DATEV\{GUID}\777.pdf", b"%PDF")
    assert prov["file_id"] == 1 and prov["structure_item_id"] == "5"


@pytest.mark.parametrize("a,b", [(5, "5 "), (" 5", 5), ("5 ", " 5"), ("a\t", "a")])
def test_same_id_ignores_surrounding_whitespace(a, b):                                     # (b)
    assert _same_id(a, b) is True and _same_id(b, a) is True


def test_a_header_dump_without_a_status_line_uses_only_its_last_block():                   # (c)
    assert parse_header_dump("a: 1\n\nb: 2\n\nc: 3\n") == {"c": "3"}
    assert parse_header_dump("") == {}


def test_a_bom_prefixed_create_answer_is_parsed():                                         # (d)
    client, _ = _client(201, ("\ufeff" + '{"id": "%s"}' % GUID).encode("utf-8"))
    assert client.create_document({"x": 1}) == {"id": GUID, "http_status": 201}


def test_a_whitespace_only_create_answer_is_empty_not_unparseable():                       # (d)
    client, _ = _client(201, b" \n\t ")
    assert client.create_document({"x": 1}) == {"http_status": 201}
    client, _ = _client(201, b"{not json")
    with pytest.raises(DatevUnparseableResponse):
        client.create_document({"x": 1})


def test_a_failing_temp_file_removal_does_not_fail_the_request(monkeypatch):               # (e)
    real = os.remove
    stuck = []

    def remove(p, *a, **k):
        if "datevprobe_" in os.path.basename(str(p)):
            stuck.append(p)
            raise PermissionError("sharing violation")
        return real(p, *a, **k)
    monkeypatch.setattr(transport.os, "remove", remove)
    r4._patch_popen(monkeypatch, r4.FakeProc(0, status=b"200 0.1 0", body=b"ok"))
    try:
        res = make_curl_sso_transport(curl="curl")("GET", "https://h/x", {})
        assert res.status == 200 and res.body == b"ok" and stuck
    finally:
        for p in stuck:
            real(p)


def test_get_document_raw_asks_for_json():                                                 # (f)
    client, calls = _client(200, b"{}")
    client.get_document_raw(GUID)
    assert calls[0][2]["Accept"] == "application/json"


def test_whoami_is_called_with_the_exact_arguments(monkeypatch):                           # (g)
    seen = {}

    class R:
        stdout = '"d\\u","S-1-5-21-1"'

    def run(args, **k):
        seen["args"], seen["k"] = list(args), k
        return R()
    monkeypatch.setattr(subprocess, "run", run)
    assert inapp._current_user_sid() == "S-1-5-21-1"
    assert os.path.basename(seen["args"][0]).lower() == "whoami.exe"
    assert seen["args"][1:] == ["/user", "/fo", "csv", "/nh"]
    assert seen["k"]["timeout"] == 10


def test_a_header_name_with_padding_is_stripped():                                         # (h)
    assert parse_header_dump("HTTP/1.1 201 Created\n  Location  : /x\n") == {"location": "/x"}
    assert parse_header_dump("HTTP/1.1 201 Created\nLocation:\t/y  \n") == {"location": "/y"}


_ARGS = dict(file_id=1, client_guid=GUID, description="d", user_guid=GUID2)


@pytest.mark.parametrize("override,label", [
    ({"description": ""}, "Bezeichnung"), ({"structure_name": " "}, "Dateiname"),
    ({"file_id": 0}, "Datei-ID"), ({"domain_id": 0}, "Domänen-ID"),
    ({"folder_id": -1}, "Ordner-ID"), ({"register_id": "x"}, "Register-ID"),
])
def test_the_validation_messages_name_the_field_in_german(override, label):               # (i)
    with pytest.raises(DatevError) as ei:
        build_create_payload(**{**_ARGS, **override})
    assert str(ei.value).startswith(f"Ungültige Angabe {label}: ")


def test_an_unknown_mandant_message_names_the_number():                                    # (i)
    client, _ = _client(200, b'[{"id": "g", "number": 5, "name": "n"}]')
    with pytest.raises(DatevError) as ei:
        client.resolve_client_guid(" 99 ")
    assert str(ei.value) == "Mandant 99 nicht gefunden (Client-Stammdaten)."
