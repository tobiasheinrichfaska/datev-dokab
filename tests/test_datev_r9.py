# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 9 (R9-1..R9-4): licence classification only for answers (not 5xx), truncated error body keeps
the status, interpreter-independent date check, invalid server file id never replaces the path id."""
import functools
import http.client
import io
import urllib.error

import pytest

from datev import transport
from datev.client import DatevConnectClient, _error_from_body
from datev.inapp import DatevService, _checked_date
from datev.types import (DatevConfig, DatevError, DatevLicenseError, HttpResponse)
from test_datev_inapp import FakeClient

CG = "0c0c0c0c-0000-4000-8000-00000000000c"
UG = "0b0b0b0b-0000-4000-8000-000000000001"


# --- R9-1 -------------------------------------------------------------------------------------
@pytest.mark.parametrize("text", ['{"error":"item 9063218 failed"}', "<html>License server busy</html>",
                                  "Lizenz fehlt"])
@pytest.mark.parametrize("status", [500, 502, 503])
def test_5xx_is_never_a_license_error(text, status):
    err = _error_from_body(text, status, "x")
    assert type(err) is DatevError and err.status == status


def test_5xx_with_the_recorded_datev_phrase_is_still_a_license_error():
    assert isinstance(_error_from_body("No License found for component K0001928 ... product 63218",
                                       500, "x"), DatevLicenseError)


@pytest.mark.parametrize("text", ["item 9063218 failed", "163218", "relicensed", "unlicensed"])
def test_license_hints_are_whole_words(text):
    assert type(_error_from_body(text, 403, "x")) is DatevError


@pytest.mark.parametrize("status", [200, 400, 403, 404])
def test_license_answer_below_500_still_classifies(status):
    assert isinstance(_error_from_body("No License found ... product 63218", status, "x"),
                      DatevLicenseError)


def _svc(post_status, body):
    def tr(m, u, h, b=None):
        if m == "POST" and u.endswith("/document-files"):
            return HttpResponse(201, {}, b'{"id":"77"}')
        if m == "POST" and u.endswith("/documents"):
            return HttpResponse(post_status, {}, body)
        return HttpResponse(404, {}, b"")
    return DatevService(DatevConnectClient(DatevConfig("https://h/datev/api/dms/v2"), tr))


def test_500_with_licence_looking_text_is_maybe_created_not_a_plain_error():
    r = _svc(500, b'{"error":"internal error, item 9063218 failed"}').file_document(
        b"%PDF", client_guid=CG, user_guid=UG, description="d")
    assert r["maybe_created"] is True and r["http_status"] == 500




# --- R9-2 -------------------------------------------------------------------------------------
def _http_error(code, reader):
    class Body(io.BytesIO):
        def read(self, *a):
            return reader()
    return urllib.error.HTTPError("https://h/x", code, "m", {"X-A": "b"}, Body())


@pytest.mark.parametrize("exc,kept", [(lambda: http.client.IncompleteRead(b"par", 100), b"par"),
                                      (lambda: OSError("reset"), b"")])
def test_error_status_with_unreadable_body_keeps_the_status(monkeypatch, exc, kept):
    def reader():
        raise exc()

    class Opener:
        def open(self, req, timeout=None):
            raise _http_error(500, reader)
    monkeypatch.setattr(transport.urllib.request, "build_opener", lambda *a, **k: Opener())
    monkeypatch.setattr(transport, "with_get_retry",
                        functools.partial(transport.with_get_retry, sleep=lambda d: None))
    res = transport.make_urllib_transport()("PUT", "https://h:1/x", {}, b"x")
    assert res.status == 500 and res.body == kept   # R10-4 [38]: the partial body is kept



# --- R9-3 -------------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["2026-11-28T24:00:00", "2026-11-28T23:59:60", "2026-11-28T12:60:00",
                                 "2026-11-28T", "2026-11-28T00:00:00Z", "2026-11-28T00:00"])
def test_date_clock_is_checked_explicitly(bad):
    with pytest.raises(DatevError):
        _checked_date(bad)


def test_date_midnight_and_last_second_are_fine():
    assert _checked_date("2026-11-28T00:00:00") == "2026-11-28T00:00:00"
    assert _checked_date("2026-11-28T23:59:59") == "2026-11-28T23:59:59"


# --- R9-4 -------------------------------------------------------------------------------------
@pytest.mark.parametrize("dfid", ["0", "-5", "9" * 20, 0, 2 ** 70, -1, 2 ** 63])
def test_invalid_server_file_id_keeps_the_path_id(dfid):
    class C(FakeClient):
        def list_structure_items(self, d):
            return [{"id": "55", "document_file_id": dfid}]
    prov, _ = DatevService(C()).capture_provenance(
        r"C:\x\0a0a0a02-0000-4000-8000-0000000000aa\9085416\Rechnung", b"x")
    assert prov["file_id"] == 9085416


def test_valid_server_file_id_still_wins():
    class C(FakeClient):
        def list_structure_items(self, d):
            return [{"id": "55", "document_file_id": "123"}]
    prov, _ = DatevService(C()).capture_provenance(
        r"C:\x\0a0a0a02-0000-4000-8000-0000000000aa\9085416\Rechnung", b"x")
    assert prov["file_id"] == 123



def test_put_500_with_licence_looking_text_is_error_class_status_500():
    def tr(m, u, h, b=None):
        return HttpResponse(500, {}, b'{"error":"fail 163218 License"}')
    c = DatevConnectClient(DatevConfig("https://h/datev/api/dms/v2"), tr)
    with pytest.raises(DatevError) as e:
        c.update_structure_item(CG, 5, 6)
    assert not isinstance(e.value, DatevLicenseError) and e.value.status == 500   # -> maybe_written
