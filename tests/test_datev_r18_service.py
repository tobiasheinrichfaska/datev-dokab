# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 18: structure-item re-check, missing baseline, file-envelope, _as_json, resolve guid,
licence classification, strict confirmation flags."""
import json

import pytest

from datev import _log
from datev.client import DatevConnectClient, _error_from_body
from datev.inapp import DatevService, sha256
from datev.types import DatevConfig, DatevError, DatevLicenseError, HttpResponse
from datev.writeback import CONFLICT_CHANGED, DECLINED, LOCKED, OK, decide_save_back

import test_datev_inapp as ti
from test_datev_inapp import FakeClient, _connected

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")
G1 = "0c0c0c0c-0000-4000-8000-0000000000a1"


def _cli(status=200, body=b"", obj=None):
    if obj is not None:
        body = json.dumps(obj).encode()
    return DatevConnectClient(CFG, lambda m, u, h, b=None: HttpResponse(status, {}, body))


# --- I1 ---
def test_writeback_refuses_when_item_points_to_another_file_now():
    client, prov, baseline = _connected()
    client.structure_items = [{"id": 9085409, "document_file_id": 5555}]
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["ok"] is False and res["verdict"] == "file_changed"
    assert client.uploaded == [] and client.puts == []


def test_writeback_refuses_when_item_vanished_and_accepts_string_ids():
    client, prov, baseline = _connected()
    client.structure_items = []
    assert DatevService(client).writeback(prov, baseline, b"x")["verdict"] == "file_changed"
    client.structure_items = [{"id": "9085409", "document_file_id": "9085411"}]
    assert DatevService(client).writeback(prov, baseline, b"x")["verdict"] == "ok"


def test_writeback_item_listing_failure_is_error_nothing_written():
    client, prov, baseline = _connected()

    def boom(doc_id):
        raise DatevError("x")
    client.list_structure_items = boom
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["verdict"] == "error" and client.uploaded == [] and client.puts == []


# --- I3 / W1 ---
@pytest.mark.parametrize("dt", [None, "", 0])
def test_decide_refuses_without_baseline_stamp(dt):
    kw = dict(user_confirmed=True, checked_out_by_other_now=False, opened_sha256="h", remote_sha256="h")
    assert decide_save_back(open_change_dt=dt, remote_change_dt=dt, **kw) == CONFLICT_CHANGED
    assert decide_save_back(open_change_dt="t", remote_change_dt=dt, **kw) == CONFLICT_CHANGED
    assert decide_save_back(open_change_dt="t", remote_change_dt="t", **kw) == OK


@pytest.mark.parametrize("dt", [None, ""])
def test_writeback_refuses_without_open_baseline(dt):
    client, prov, baseline = _connected()
    baseline["open_change_dt"] = dt
    client.document = {"checked_out": False}
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["ok"] is False and client.puts == [] and client.uploaded == []


@pytest.mark.parametrize("doc", [None, {}, [], "x"])
def test_writeback_refuses_non_dict_or_empty_remote_doc(doc):
    client, prov, baseline = _connected()
    client.get_document = lambda i: doc
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["ok"] is False and client.puts == []


def test_capture_provenance_logs_when_get_document_fails():
    client = FakeClient(structure_items=[{"id": 1, "document_file_id": 2}])

    def boom(i):
        raise DatevError("down")
    client.get_document = boom
    seen = []
    _log.set_diag(seen.append)
    try:
        _, baseline = DatevService(client).capture_provenance(
            r"C:\x\0a0a0a01-0000-4000-8000-000000000001\2\f", b"b")
    finally:
        _log.set_diag(None)
    assert baseline["open_change_dt"] is None
    assert any("get_document" in m for m in seen)


# --- W3 ---
@pytest.mark.parametrize("c", [1, "yes", None, 0])
def test_confirmation_must_be_exactly_true(c):
    assert decide_save_back(user_confirmed=c, checked_out_by_other_now=False, open_change_dt="t",
                            remote_change_dt="t", opened_sha256="h", remote_sha256="h") == DECLINED


@pytest.mark.parametrize("o", [None, 0, "", 1, "x"])
def test_other_checkout_must_be_exactly_false(o):
    assert decide_save_back(user_confirmed=True, checked_out_by_other_now=o, open_change_dt="t",
                            remote_change_dt="t", opened_sha256="h", remote_sha256="h") == LOCKED


def test_writeback_truthy_non_true_confirmation_declines():
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"x", user_confirmed=1)
    assert res["verdict"] == DECLINED and client.puts == []


# --- C2 ---
def test_file_with_license_envelope_raises():
    env = b'\xef\xbb\xbf {"error":"x","error_description":"No License found for component K0001928"}'
    with pytest.raises(DatevLicenseError):
        _cli(200, env).get_document_file(1)
    with pytest.raises(DatevError):
        _cli(200, b'{"error":"boom"}').get_document_file(1)


def test_real_pdf_and_big_or_plain_json_bodies_unaffected():
    pdf = b"%PDF-1.7 {\"error\":\"x\"}"
    assert _cli(200, pdf).get_document_file(1) == pdf
    big = b'{"error":"x","pad":"' + b"a" * 5000 + b'"}'
    assert _cli(200, big).get_document_file(1) == big
    ok = b'{"fine": 1}'
    assert _cli(200, ok).get_document_file(1) == ok


# --- C1 ---
@pytest.mark.parametrize("body", [b"", b"   \n", b"\xef\xbb\xbf", b"\xef\xbb\xbf \r\n"])
def test_as_json_blank_body_is_none(body):
    assert _cli(200, body).get_document("d") is None


def test_as_json_strips_bom_and_whitespace():
    assert _cli(200, b'\xef\xbb\xbf \n{"a": 1}\n').get_document("d") == {"a": 1}
    with pytest.raises(DatevError):
        _cli(200, b'\xef\xbb\xbf{"error":"x"}').get_document("d")


# --- C3 ---
@pytest.mark.parametrize("n", [None, "", "  ", True, 1.5, [], {}])
def test_resolve_client_guid_rejects_bad_number(n):
    with pytest.raises(DatevError):
        _cli(obj=[{"id": G1, "number": "1"}]).resolve_client_guid(n)


@pytest.mark.parametrize("guid", ["g-1", "", None, 5, G1 + "x"])
def test_resolve_client_guid_requires_guid_id(guid):
    with pytest.raises(DatevError):
        _cli(obj=[{"id": guid, "number": "1"}]).resolve_client_guid("1")


def test_resolve_client_guid_skips_odd_numbers():
    rows = [{"id": G1, "number": None}, {"id": G1, "number": 1.0}, {"id": G1, "number": True},
            {"id": G1, "number": ["1"]}, {"id": G1, "number": 1, "name": "ok"}]
    assert _cli(obj=rows).resolve_client_guid("1")["guid"] == G1
    with pytest.raises(DatevError):
        _cli(obj=rows[:4]).resolve_client_guid("1")


# --- C4 ---
@pytest.mark.parametrize("text", ["File 63218 not found", "license plate not found", "Dokument 63218 fehlt"])
@pytest.mark.parametrize("status", [404, 410, 409, 422])
def test_ordinary_4xx_texts_are_not_licence(text, status):
    assert type(_error_from_body(text, status, "x")) is DatevError


@pytest.mark.parametrize("status", [200, 401, 403, 404])
def test_recorded_licence_texts_still_licence(status):
    assert isinstance(_error_from_body("No License found for component K0001928 ... product 63218",
                                       status, "x"), DatevLicenseError)


def test_loose_words_still_licence_at_403_and_400():
    assert isinstance(_error_from_body("63218", 403, "x"), DatevLicenseError)
    assert isinstance(_error_from_body("Lizenz fehlt", 403, "x"), DatevLicenseError)
    assert isinstance(_error_from_body("module licensed? no", 400, "x"), DatevLicenseError)
