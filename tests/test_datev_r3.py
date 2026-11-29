# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 3 (R3-1 .. R3-7): curl retries GET only, maybe_created contract, one error-envelope
rule, GUID-only document ids, config/base_url policy, id range, public exports."""
import http.server
import json
import os
import shutil
import ssl
import stat
import subprocess
import sys
import threading
import time

import pytest

import datev
from datev import config, transport
from datev.client import DatevConnectClient, _ascii_id
from datev.inapp import DatevService
from datev.transport import build_curl_args, make_curl_sso_transport, parse_write_out
from datev.types import (DatevAuthError, DatevConfig, DatevError, DatevLicenseError,
                         DatevMaybeCreated, DatevUnparseableResponse, HttpResponse)

from test_datev_inapp import FakeClient

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")
GUID = "0a0a0a01-0000-4000-8000-000000000001"


def _client(status=200, body=b"", headers=None):
    return DatevConnectClient(CFG, lambda m, u, h, b=None: HttpResponse(status, headers or {}, body))


def _raising_client(exc):
    def tr(m, u, h, b=None):
        raise exc
    return DatevConnectClient(CFG, tr)


# --- R3-1: curl --retry only for GET -----------------------------------------------------------
@pytest.mark.parametrize("method", ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"])
def test_curl_itself_never_retries(method):
    # curl's HTTP-5xx retry rules differ between versions (CI: a 503 on GET was not retried by
    # the ubuntu-26.04 curl) -> the single GET retry lives in Python (with_get_retry), not in flags.
    args = build_curl_args(method, "https://h/x", {}, False, "o", curl="curl")
    assert not [a for a in args if a.startswith("--retry")]


def _seq(*results):
    calls = []

    def once(method, url, headers, body=None):
        calls.append(method)
        r = results[min(len(calls), len(results)) - 1]
        if isinstance(r, Exception):
            raise r
        return r
    return once, calls


def _R(status):
    return HttpResponse(status, {}, b"")


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504])
def test_get_retries_once_on_transient_status(method, status):
    once, calls = _seq(_R(status), _R(200))
    slept = []
    r = transport.with_get_retry(once, sleep=slept.append)(method, "u", {})
    assert r.status == 200 and len(calls) == 2 and slept == [2]


def test_get_retry_is_bounded_to_one():
    once, calls = _seq(_R(503), _R(503), _R(200))
    assert transport.with_get_retry(once, sleep=lambda s: None)("GET", "u", {}).status == 503
    assert len(calls) == 2


def test_get_retries_once_on_transport_failure():
    once, calls = _seq(DatevError("SSO/curl fehlgeschlagen: x"), _R(200))
    assert transport.with_get_retry(once, sleep=lambda s: None)("GET", "u", {}).status == 200
    assert len(calls) == 2


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
def test_non_get_is_never_retried(method):
    once, calls = _seq(_R(503), _R(201))
    assert transport.with_get_retry(once, sleep=lambda s: None)(method, "u", {}, b"x").status == 503
    assert len(calls) == 1
    once, calls = _seq(DatevError("boom"), _R(201))
    with pytest.raises(DatevError):
        transport.with_get_retry(once, sleep=lambda s: None)(method, "u", {}, b"x")
    assert len(calls) == 1


@pytest.mark.parametrize("status", [200, 304, 400, 401, 404])
def test_get_does_not_retry_other_statuses(status):
    once, calls = _seq(_R(status), _R(200))
    assert transport.with_get_retry(once, sleep=lambda s: None)("GET", "u", {}).status == status
    assert len(calls) == 1


def _tls_server(tmp_path, handler):
    if not shutil.which("openssl") or not shutil.which("curl"):
        pytest.skip("openssl/curl not available")
    crt, key = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", crt, "-days", "1", "-subj", "/CN=127.0.0.1"],
                   check=True, capture_output=True)
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _plain_curl(method, url, tmp_path, body=b"{}"):
    """The real argument list, minus Negotiate (a sandbox curl may lack SPNEGO)."""
    bp = tmp_path / "body"
    bp.write_bytes(body)
    args = build_curl_args(method, url, {"Content-Type": "application/json"}, True,
                           str(tmp_path / "out"), str(bp) if method != "GET" else None,
                           str(tmp_path / "hdr"), curl="curl")
    i = args.index("--negotiate")
    del args[i:i + 3]
    return subprocess.run(args, capture_output=True, text=True, timeout=30)


def test_a_503_on_post_is_sent_exactly_once(tmp_path):
    hits = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", 0)))
            hits.append(1)
            self.send_response(503 if len(hits) == 1 else 201)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = _tls_server(tmp_path, H)
    try:
        r = _plain_curl("POST", f"https://127.0.0.1:{srv.server_port}/datev/api/dms/v2/documents",
                        tmp_path)
    finally:
        srv.shutdown()
        srv.server_close()
    status, appconnect, uploaded = parse_write_out(r.stdout)      # real curl's -w text
    assert status == 503 and len(hits) == 1
    assert appconnect > 0 and uploaded > 0


def test_a_503_on_get_is_still_retried(tmp_path):
    hits = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(1)
            self.send_response(503 if len(hits) == 1 else 200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = _tls_server(tmp_path, H)
    try:
        def once(method, url, headers, body=None):      # real curl, one attempt, no curl retry
            r = _plain_curl(method, url, tmp_path)
            return HttpResponse(parse_write_out(r.stdout)[0], {}, b"")
        r = transport.with_get_retry(once, sleep=lambda s: None)(
            "GET", f"https://127.0.0.1:{srv.server_port}/x", {})
    finally:
        srv.shutdown()
        srv.server_close()
    assert r.status == 200 and len(hits) == 2


# --- R3-1: maybe_created -------------------------------------------------------------------------
@pytest.mark.parametrize("exc", [
    DatevError("Zeitüberschreitung nach 40s"),                    # transport: no status
    DatevError("SSO/curl fehlgeschlagen: x"),
    OSError("connection reset"),                                  # raw urllib/socket error
    TimeoutError("t"),
])
def test_transport_failure_on_create_is_maybe_created(exc):
    with pytest.raises(DatevMaybeCreated):
        _raising_client(exc).create_document({"a": 1})


@pytest.mark.parametrize("status", [500, 502, 503, 504, 599])
def test_5xx_on_create_is_maybe_created(status):
    with pytest.raises(DatevMaybeCreated) as ei:
        _client(status, b"busy").create_document({})
    assert ei.value.status == status and isinstance(ei.value, DatevError)


@pytest.mark.parametrize("status,body", [
    (400, b'{"error_description":"nope"}'), (404, b""), (409, b"x"), (499, b""),
    (301, b""), (303, b""),
])
def test_4xx_3xx_on_create_is_a_plain_error(status, body):
    with pytest.raises(DatevError) as ei:
        _client(status, body).create_document({})
    assert not isinstance(ei.value, DatevMaybeCreated)


def test_401_and_license_on_create_are_plain_errors():
    with pytest.raises(DatevAuthError):
        _client(401).create_document({})
    # the RECORDED DATEV licence text is an answer: a plain (non-maybe_created) error, whatever the status
    rec = b'{"error":"x","error_description":"No License found for component K0001928 ... product 63218"}'
    for status in (200, 403, 500):
        with pytest.raises(DatevLicenseError) as ei:
            _client(status, rec).create_document({})
        assert not isinstance(ei.value, DatevMaybeCreated)
    # round 9: any OTHER 5xx text (even with "Lizenz") is an unknown outcome, not a licence refusal
    with pytest.raises(DatevMaybeCreated):
        _client(500, b'{"error_description":"Lizenz fehlt"}').create_document({})


def _svc_with(create_exc):
    class C(FakeClient):
        def create_document(self, payload):
            raise create_exc
    c = C(new_file_id=4711)
    c.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]
    return DatevService(c)


def test_file_document_reports_maybe_created_with_a_new_key():
    res = _svc_with(DatevMaybeCreated("503", 503)).file_document(
        b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="Rechnung 1")
    assert res["ok"] is False and res["maybe_created"] is True
    assert res["file_id"] == 4711
    assert "möglicherweise angelegt – in DATEV prüfen" in res["error"]
    assert "Rechnung 1" in res["error"]
    assert "created" not in res and "provenance" not in res


def test_file_document_plain_errors_still_raise():
    with pytest.raises(DatevError) as ei:
        _svc_with(DatevError("bad", 400)).file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")
    assert not isinstance(ei.value, DatevMaybeCreated)


def test_post_documents_through_the_real_client_hits_the_transport_once():
    calls = []

    def tr(m, u, h, b=None):
        calls.append((m, u))
        if u.endswith("/users"):
            return HttpResponse(200, {}, json.dumps([{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]).encode())
        if u.endswith("/document-files"):
            return HttpResponse(201, {}, b'{"id":"77"}')
        return HttpResponse(503, {}, b"busy")
    res = DatevService(DatevConnectClient(CFG, tr)).file_document(
        b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")
    assert res["maybe_created"] is True and res["file_id"] == 77
    assert [c for c in calls if c[1].endswith("/documents")] == [("POST", CFG.base_url + "/documents")]


# --- R3-2: one error-envelope rule ----------------------------------------------------------------
def test_null_error_fields_are_not_an_error_on_create():
    res = _client(201, json.dumps({"id": GUID, "error": None}).encode()).create_document({})
    assert res["id"] == GUID


def test_null_error_fields_are_not_an_error_on_get_document():
    d = _client(200, json.dumps({"id": GUID, "error": None, "error_description": None}).encode()
                ).get_document(GUID)
    assert d["id"] == GUID


@pytest.mark.parametrize("body", [{"error": "x"}, {"error_description": "x"},
                                  {"error": None, "error_description": "Lizenz"}])
def test_truthy_error_still_raises_everywhere(body):
    raw = json.dumps(body).encode()
    with pytest.raises(DatevError):
        _client(200, raw).get_document(GUID)
    with pytest.raises(DatevError):
        _client(201, raw).create_document({})
    with pytest.raises(DatevError):
        _client(200, raw).delete_document(GUID)


@pytest.mark.parametrize("body", [{"error": ""}, {"error": False}, {"error": 0}, {"error": []}])
def test_falsy_error_values_are_not_errors(body):
    assert _client(200, json.dumps(body).encode()).delete_document(GUID)["http_status"] == 200
    assert isinstance(_client(200, json.dumps(body).encode()).get_document(GUID), dict)


def test_a_valid_id_wins_over_an_error_field_on_create():
    res = _client(201, json.dumps({"id": GUID, "error": "warn"}).encode()).create_document({})
    assert res["id"] == GUID


# --- R3-3: the document id must be a GUID ------------------------------------------------------------
@pytest.mark.parametrize("loc", [
    "https://h/datev/api/dms/v2/documents/", "https://h/datev/api/dms/v2/documents",
    "documents", "https://h/x/documents/12345", "https://h/x/documents/not-a-guid?x=1",
])
def test_a_non_guid_location_yields_no_id(loc):
    res = _client(201, b"", {"location": loc}).create_document({})
    assert "id" not in res and res["http_status"] == 201


@pytest.mark.parametrize("loc", [f"https://h/x/documents/{GUID}", f"https://h/x/documents/{GUID}/",
                                 f"https://h/x/documents/{GUID}?a=1#f"])
def test_a_guid_location_is_used(loc):
    assert _client(201, b"", {"location": loc}).create_document({})["id"] == GUID


@pytest.mark.parametrize("ident", [123, "documents", "x", True, [GUID], ""])
def test_a_non_guid_body_id_is_not_trusted(ident):
    res = _client(201, json.dumps({"id": ident}).encode()).create_document({})
    assert "id" not in res or res["id"] == ""  # never ok-linked


def test_body_id_non_guid_falls_back_to_a_valid_location():
    res = _client(201, b'{"id":123}', {"location": f"/documents/{GUID}"}).create_document({})
    assert res["id"] == GUID


def test_file_document_with_non_guid_response_is_created_unlinked():
    def tr(m, u, h, b=None):
        if u.endswith("/users"):
            return HttpResponse(200, {}, json.dumps([{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]).encode())
        if u.endswith("/document-files"):
            return HttpResponse(201, {}, b'{"id":"77"}')
        return HttpResponse(201, {"location": "https://h/v2/documents/"}, b"")
    res = DatevService(DatevConnectClient(CFG, tr)).file_document(
        b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")
    assert res["ok"] is False and res["created"] is True and res["linked"] is False


# --- R3-5: config policy -----------------------------------------------------------------------------
def test_deeply_nested_config_is_a_datev_error(tmp_path):
    p = tmp_path / "datev.config.json"
    p.write_text("[" * 100000)
    with pytest.raises(DatevError, match="datev.config.json"):
        config.load_config(p)


@pytest.mark.skipif(sys.platform == "win32", reason="symlink privileges")
def test_dangling_symlink_config_is_a_datev_error(tmp_path):
    p = tmp_path / "datev.config.json"
    p.symlink_to(tmp_path / "gone.json")
    with pytest.raises(DatevError, match="datev.config.json"):
        config.load_config(p)


def test_absent_config_is_still_empty(tmp_path):
    assert config.load_config(tmp_path / "datev.config.json") == {}


BAD_URLS = ["https://[::1", "https://h\x00st", "https://h:99999999", "https://h:abc",
            "https://h\nx", "https://h\x7f", "http://h", "ftp://h", "https://u:p@h",
            "https://", "", "not-a-url", 5, None, ["https://h"]]


@pytest.mark.parametrize("raw", BAD_URLS)
def test_validate_base_url_rejects(raw):
    with pytest.raises(DatevError):
        config.validate_base_url(raw)


def test_validate_base_url_accepts_plain_https():
    assert config.validate_base_url("https://srv:58452/datev/api/accounting/v1") == "https://srv:58452"
    assert config.validate_base_url("https://[::1]:58452") == "https://[::1]:58452"


@pytest.mark.parametrize("raw", [u for u in BAD_URLS if isinstance(u, str) and u])
def test_dms_base_url_never_raises_and_defaults(raw):
    assert config.dms_base_url({"base_url": raw}) == config.DEFAULT_BASE + config.DMS_PATH


@pytest.fixture
def cfgdir(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "basis_dir", lambda: tmp_path)
    seen = []

    def fake_factory(allow_self_signed=False, *a, **k):
        seen.append(("factory", allow_self_signed))

        def tr(method, url, headers, body=None):
            seen.append(url)
            return HttpResponse(200, {}, b'{"feature":"DokAb"}')
        return tr
    monkeypatch.setattr(transport, "make_curl_sso_transport", fake_factory)
    return tmp_path, seen


@pytest.mark.parametrize("raw", ["https://[::1", "https://h\x00st", "https://h:abc", "http://h"])
def test_connect_with_a_bad_override_raises_datev_error(cfgdir, raw):
    with pytest.raises(DatevError):
        DatevService.connect({"dms_base_url": raw}, my_sid="S-1")


@pytest.mark.parametrize("raw", ["https://[::1", "https://h\x00st", "https://h:abc"])
def test_connect_with_a_bad_file_base_url_raises_datev_error(cfgdir, raw):
    d, _ = cfgdir
    (d / "datev.config.json").write_text(json.dumps({"base_url": raw}))
    with pytest.raises(DatevError):
        DatevService.connect({}, my_sid="S-1")


def test_override_beats_a_recursion_error_file(cfgdir):
    d, seen = cfgdir
    (d / "datev.config.json").write_text("[" * 100000)
    DatevService.connect({"dms_base_url": "https://good:1"}, my_sid="S-1")
    assert any(isinstance(s, str) and s.startswith("https://good:1/datev/api/dms/v2") for s in seen)


def test_override_with_broken_file_drops_file_verify_tls(cfgdir):
    d, seen = cfgdir
    (d / "datev.config.json").write_text('{"verify_tls": false, "base_url": [')   # broken
    DatevService.connect({"dms_base_url": "https://other:1"}, my_sid="S-1")
    assert ("factory", False) in seen            # verify_tls:false of the file is NOT applied


def test_unset_override_uses_the_file_base_url(cfgdir):
    d, seen = cfgdir
    (d / "datev.config.json").write_text(json.dumps({"base_url": "https://filehost:2"}))
    DatevService.connect({}, my_sid="S-1")
    assert any(isinstance(s, str) and s.startswith("https://filehost:2/datev/api/dms/v2")
               for s in seen)


# --- R3-6: id range 1..2**63-1 ---------------------------------------------------------------------------
@pytest.mark.parametrize("value,expected", [
    (1, 1), ("1", 1), ("007", 7), (2**63 - 1, 2**63 - 1), (str(2**63 - 1), 2**63 - 1),
    ("1234567890123456789", 1234567890123456789), ("9" * 18, int("9" * 18)),
])
def test_ascii_id_accepts_the_int64_range(value, expected):
    assert _ascii_id(value, "id") == expected


@pytest.mark.parametrize("value", [0, -1, "0", "000", "-1", 2**63, str(2**63), "9" * 19, "1" * 20,
                                   "1" * 5000, " 5", "5 ", "5\n", "٣", "５", True, False, 1.0,
                                   None, [1], {}])
def test_ascii_id_rejects(value):
    with pytest.raises(DatevError):
        _ascii_id(value, "id")


def test_18_digits_ok_19_digit_overflow_rejected():
    assert _ascii_id("9" * 18, "x") == int("9" * 18)
    with pytest.raises(DatevError):
        _ascii_id("9" * 19, "x")           # 9999999999999999999 > 2**63-1


def test_update_structure_item_normalises_the_sid_in_url_and_body():
    seen = []

    def tr(m, u, h, b=None):
        seen.append((m, u, b))
        return HttpResponse(204, {}, b"")
    DatevConnectClient(CFG, tr).update_structure_item(GUID, "007", "0042")
    (_, url, body), = seen
    assert url.endswith(f"/documents/{GUID}/structure-items/7")
    assert json.loads(body) == {"id": 7, "document_file_id": 42}


def test_update_structure_item_rejects_whitespace_sid_without_a_request():
    seen = []
    c = DatevConnectClient(CFG, lambda m, u, h, b=None: seen.append(u) or HttpResponse(204, {}, b""))
    with pytest.raises(DatevError):
        c.update_structure_item(GUID, " 5", 1)
    assert seen == []


def test_writeback_validates_the_ids_before_the_upload():
    from datev.inapp import sha256
    from datev.writeback import valid_provenance
    original = b"%PDF orig"
    for sid in ("9" * 19, "0", 0, -3):
        c = FakeClient(document={"change_date_time": "t"}, file_bytes=original)
        prov = {"doc_guid": GUID, "file_id": 5, "structure_item_id": sid}
        assert valid_provenance(prov) is False
        res = DatevService(c).writeback(
            prov, {"open_change_dt": "t", "opened_sha256": sha256(original)}, b"%PDF new")
        assert res["ok"] is False
        assert c.uploaded == [] and c.puts == []        # nothing uploaded, nothing orphaned


@pytest.mark.parametrize("fid", [0, -1, 2**63])
def test_valid_provenance_rejects_out_of_range_file_ids(fid):
    from datev.writeback import valid_provenance
    assert not valid_provenance({"doc_guid": GUID, "file_id": fid})


@pytest.mark.parametrize("sid", [1, "1", 2**63 - 1, "9223372036854775807"])
def test_valid_provenance_accepts_the_range(sid):
    from datev.writeback import valid_provenance
    assert valid_provenance({"doc_guid": GUID, "file_id": 5, "structure_item_id": sid})


# --- R3-7: exports ------------------------------------------------------------------------------------------
def test_new_exceptions_are_exported():
    for name in ("DatevUnparseableResponse", "DatevMaybeCreated"):
        assert name in datev.__all__ and hasattr(datev, name)
    assert issubclass(datev.DatevMaybeCreated, datev.DatevError)
    assert issubclass(datev.DatevUnparseableResponse, datev.DatevError)


# --- mutation survivors --------------------------------------------------------------------------------------
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell")
def test_curl_is_killed_not_waited_for_on_keyboard_interrupt(tmp_path, monkeypatch):
    script = tmp_path / "slowcurl.sh"
    script.write_text("#!/bin/sh\nexec sleep 60\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    real = transport.subprocess.Popen

    class Spy(real):
        def wait(self, timeout=None):
            if timeout is not None:
                raise KeyboardInterrupt
            return super().wait(timeout)

    monkeypatch.setattr(transport.subprocess, "Popen", Spy)
    t0 = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        make_curl_sso_transport(curl=str(script), timeout=50)("GET", "https://h/x", {}, None)
    assert time.monotonic() - t0 < 10        # killed at once; an un-killed `sleep 60` blocks wait()


@pytest.mark.parametrize("status", [200, 201, 299])
def test_unparseable_2xx_bounds_are_created_unlinked(status):
    class C(FakeClient):
        def create_document(self, payload):
            raise DatevUnparseableResponse("x", status, "<html>")
    c = C()
    c.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]
    res = DatevService(c).file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")
    assert res["created"] is True and res["http_status"] == status


@pytest.mark.parametrize("status", [None, 199, 300, 400, 500])
def test_unparseable_outside_2xx_or_without_status_raises(status):
    class C(FakeClient):
        def create_document(self, payload):
            raise DatevUnparseableResponse("x", status, "<html>")
    c = C()
    c.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]
    with pytest.raises(DatevUnparseableResponse):
        DatevService(c).file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")


def test_a_300_is_a_redirect_error_and_299_is_success():
    with pytest.raises(DatevError, match="Weiterleitung"):
        _client(300).get_info()
    assert _client(299, b"{}").get_info() == {}
