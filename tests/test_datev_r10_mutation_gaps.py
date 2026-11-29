# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 10 (R10-4): one deterministic assertion per real survivor of the round-10 mutation run
(134 fresh mutants over all modules; the bracketed numbers are the mutant indices of that run).

Survivors deliberately NOT pinned (equivalent, justified in the round-10 report):
[20] ``_send_url`` body parameter (both callers are body-less GETs) · [44]/[45] ``startswith("HTTP/1")``
and the ``HTTP/`` line guard in ``parse_header_dump`` (curl runs ``--http1.1``; a status line without ``:``
is skipped anyway) · [67] ``ord(c) < 31`` (0x1f is category Cc and rejected by the next check with the
same error) · [83] ``.lower()`` in ``self_signed_allowed`` (``urlparse().hostname`` is already lower-case) ·
[102] hour <= 24 (``fromisoformat`` rejects 24:00 on 3.12/3.13, the explicit check only matters on 3.14) ·
[103]/[104] minute/second <= 60 (``fromisoformat`` rejects 60 itself) · [108] ``.lstrip("-")`` (a negative id
stays a str and is ignored either way; only the warning differs) · [112] ``checkout_label`` operand order
(both operands present returns earlier)."""
import base64
import json
import logging
import os

import pytest

from datev import inapp
from datev.client import DatevConnectClient, _error_from_body
from datev.config import iam_base_url, master_data_base_url, validate_base_url
from datev.inapp import DatevService, _parse_folders, _same_id, _write_backup_atomic
from datev.provenance import parse_checkout_path
from datev.transport import build_curl_args
from datev.types import DatevConfig, DatevError, DatevLicenseError, HttpResponse

from test_datev_inapp import FakeClient

CFG = DatevConfig("https://h/datev/api/dms/v2")
GUID = "0a0a0a01-0000-4000-8000-000000000001"


def _spy(status=200, body=b"{}", headers=None):
    calls = []

    def tr(method, url, hdrs, b=None):
        calls.append((method, url, dict(hdrs)))
        return HttpResponse(status, headers or {}, body)
    return tr, calls


# --- config: userinfo in a base url ([70], security) ---------------------------------------------
@pytest.mark.parametrize("url", ["https://user@h", "https://h@evil/", "https://@h", "https://u:p@h",
                                 "https://user@h:443/datev"])
def test_base_url_with_any_userinfo_is_refused(url):                                 # [70]
    with pytest.raises(DatevError):
        validate_base_url(url)


def test_base_url_without_userinfo_is_accepted():
    assert validate_base_url("https://h:58452/datev") == "https://h:58452"


@pytest.mark.parametrize("fn", [master_data_base_url, iam_base_url])
@pytest.mark.parametrize("base", ["https:///x", "//h/x", "h", "", None])
def test_derived_bases_need_scheme_and_host(fn, base):                               # [85]
    assert fn(base, default="DEF") == "DEF"


# --- client: licence classification, status, auth, query, accept -------------------------------
@pytest.mark.parametrize("text,status", [
    ("K0001928", 500),                      # [0] the component id alone is a licence refusal at 5xx
    ("No Licence found for x", 502),        # [1] British spelling of the recorded phrase
    ("Lizenzen fehlen", 403),               # [3] \w* suffix (German plural)
    ("module licensed? no", 400),           # [4] \w* suffix (licen[sc]e\w*)
])
def test_licence_classification(text, status):
    assert isinstance(_error_from_body(text, status, "x"), DatevLicenseError)


def test_licence_error_keeps_the_http_status():                                      # [11]
    e = _error_from_body("No License found for component K0001928", 403, "x")
    assert isinstance(e, DatevLicenseError) and e.status == 403


def test_basic_credentials_are_utf8_encoded():                                       # [19]
    tr, calls = _spy()
    DatevConnectClient(DatevConfig("https://h/d", username="üser", password="pä€"), tr).get_info()
    sent = calls[0][2]["Authorization"]
    assert base64.b64decode(sent.split(" ", 1)[1]) == "üser:pä€".encode("utf-8")


def test_list_domains_filter_reaches_the_query():                                    # [23]
    tr, calls = _spy(body=b"[]")
    DatevConnectClient(CFG, tr).list_domains(filter="name eq 'x'")
    assert "filter=" in calls[0][1] and "name" in calls[0][1]


def test_document_file_is_requested_as_octet_stream():                               # [25]
    tr, calls = _spy(body=b"%PDF")
    assert DatevConnectClient(CFG, tr).get_document_file(5) == b"%PDF"
    assert calls[0][2]["Accept"] == "application/octet-stream"


def test_create_document_tolerates_a_bom_before_the_json_body():                     # [36]
    tr, _ = _spy(201, b"\xef\xbb\xbf" + json.dumps({"id": GUID}).encode())
    res = DatevConnectClient(CFG, tr).create_document({"x": 1})
    assert res["id"] == GUID and res["http_status"] == 201


# --- transport: HEAD detection is case-insensitive in the public arg builder --------------------
@pytest.mark.parametrize("m", ["head", "Head", "HEAD"])
def test_build_curl_args_head_is_dash_i_in_any_case(m):                              # [55]
    a = build_curl_args(m, "https://h/x", {}, False, "/o")
    assert "-I" in a and "-X" not in a


# --- provenance / inapp -------------------------------------------------------------------------
def test_checkout_path_with_guid_as_first_segment():                                 # [101]
    assert parse_checkout_path(GUID + "\\123") == {"doc_guid": GUID, "file_id": 123}
    assert parse_checkout_path(GUID + "/123") == {"doc_guid": GUID, "file_id": 123}


def test_folders_accept_the_singular_register_key():                                 # [114]
    out = _parse_folders([{"id": 1, "name": "F", "register": [{"id": 2, "name": "R"}]}])
    assert out == [{"id": 1, "name": "F", "registers": [{"id": 2, "name": "R"}]}]


@pytest.mark.parametrize("a,b", [(True, 1), (1, True), (False, 0), (True, True), (None, None)])
def test_same_id_never_matches_a_bool_or_none(a, b):                                 # [121]
    assert _same_id(a, b) is False


def test_same_id_still_matches_int_and_numeric_string():
    assert _same_id(5, "5") and _same_id(" 5 ", 5) and not _same_id(5, 6)


def test_backup_is_flushed_before_it_is_fsynced(tmp_path, monkeypatch):              # [126]
    seen = []
    real = os.fsync

    def spy(fd):
        seen.append(os.fstat(fd).st_size)
        return real(fd)
    monkeypatch.setattr(os, "fsync", spy)
    data = b"%PDF-1.7 payload"
    _write_backup_atomic(str(tmp_path / "b.pdf"), data)
    assert seen == [len(data)]             # the bytes had left the userspace buffer when fsync ran


def test_unreadable_change_date_is_none_not_empty():                                 # [128]
    class Boom(FakeClient):
        def get_document(self, *a, **k):
            raise DatevError("down", 500)
    assert DatevService(Boom())._safe_change_dt(GUID) is None


def test_list_clients_strips_the_number():                                           # [131]
    class C(FakeClient):
        def list_clients(self):
            return [{"id": "g", "number": " 12 ", "name": "n"}]
    assert DatevService(C()).list_clients() == [{"guid": "g", "number": "12", "name": "n"}]

