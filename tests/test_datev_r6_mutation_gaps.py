# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 6: tests for the surviving mutants of the round-6 mutation run (the cheapest
deterministic assertion for each). Mutant numbers refer to the round-6 harness list."""
import gc
import http.server
import inspect
import json
import subprocess
import threading
import warnings

import pytest

from datev import _log, transport
from datev.client import DatevConnectClient, _ascii_id
from datev.config import is_loopback
from datev.endpoints import ENDPOINTS, build_url
from datev.inapp import DatevService, build_create_payload, checkout_label
from datev.provenance import parse_checkout_path
from datev.synthetic_pdf import make_test_pdf
from datev.transport import (build_curl_args, make_curl_sso_transport, make_urllib_transport,
                             parse_header_dump)
from datev.types import DatevConfig, DatevError, DatevLicenseError, HttpResponse
from datev.writeback import OK, decide_save_back, is_connected

from test_datev_inapp import GUID, FakeClient
from test_datev_r4 import FakeProc

BASE = "https://h:1/datev/api/dms/v2"


def _client(status=200, obj=None, body=None, headers=None, cfg=None):
    raw = body if body is not None else json.dumps(obj).encode()
    calls = []

    def tr(method, url, hdrs, b=None):
        calls.append({"method": method, "url": url, "headers": hdrs, "body": b})
        return HttpResponse(status, headers or {}, raw)
    return DatevConnectClient(cfg or DatevConfig(base_url=BASE), tr), calls


# --- #0 ids: a 20-character (zero-padded) string is not an id --------------------------------------
def test_ascii_id_length_limit_is_19_characters():
    assert _ascii_id("0" * 18 + "1", "x") == 1                  # 19 characters
    with pytest.raises(DatevError):
        _ascii_id("0" * 19 + "1", "x")                         # 20 characters, value 1
    with pytest.raises(DatevError):
        _ascii_id("1" * 20, "x")


# --- #6 HTTP 400 is an error even when the body looks harmless ---------------------------------------
def test_http_400_is_an_error_whatever_the_body():
    c, _ = _client(400, obj={"a": 1})
    with pytest.raises(DatevError) as ei:
        c.get_info()
    assert ei.value.status == 400


# --- #11 every license hint classifies ---------------------------------------------------------------
@pytest.mark.parametrize("hint", ["Lizenz", "No License found", "K0001928", "product 63218"])
def test_each_license_hint_maps_to_license_error(hint):
    c, _ = _client(403, obj={"error_description": f"x {hint} y"})
    with pytest.raises(DatevLicenseError):
        c.get_info()


# --- #14/#15 Mandant numbers are compared without surrounding whitespace ------------------------------
@pytest.mark.parametrize("wanted,row_number", [(" 10001 ", "10001"), ("10001", " 10001 "),
                                               (10001, "10001\n")])
def test_resolve_client_guid_ignores_surrounding_whitespace(wanted, row_number):
    c, _ = _client(obj=[{"id": "0c0c0c0c-0000-4000-8000-0000000000a1", "number": row_number, "name": "A"}])
    assert c.resolve_client_guid(wanted)["guid"] == "0c0c0c0c-0000-4000-8000-0000000000a1"


# --- #20 a created id must be a whole GUID (security relevant: no "<GUID>junk") ------------------------
def test_create_document_body_id_with_trailing_junk_is_not_an_id():
    c, _ = _client(201, obj={"id": GUID + "junk"})
    res = c.create_document({})
    assert "id" not in res and res["http_status"] == 201
    c, _ = _client(201, obj={"id": "x" + GUID})
    assert "id" not in c.create_document({})


# --- #23 the server's own "http_status" key cannot override the real status ------------------------------
def test_create_document_http_status_is_the_real_status():
    c, _ = _client(201, obj={"id": GUID, "http_status": 1})
    assert c.create_document({})["http_status"] == 201             # the body's own key does not win
    c, _ = _client(201, obj={"id": GUID})
    assert c.create_document({})["http_status"] == 201


# --- #24 an empty JSON object/array body is still reported ---------------------------------------------
@pytest.mark.parametrize("raw", [b"{}", b"[]"])
def test_create_document_empty_json_body_is_surfaced(raw):
    c, _ = _client(201, body=raw)
    res = c.create_document({})
    assert res["http_status"] == 201 and res["body"] == json.loads(raw) and "id" not in res


# --- #26 Basic auth needs BOTH user and password ---------------------------------------------------------
@pytest.mark.parametrize("user,pw", [("u@d", None), (None, "pw"), ("u@d", ""), ("", "pw")])
def test_basic_header_needs_user_and_password(user, pw):
    c, calls = _client(obj={"feature": "DokAB"},
                       cfg=DatevConfig(base_url=BASE, username=user, password=pw))
    c.get_info()
    assert "Authorization" not in calls[0]["headers"]


# --- #30/#31/#40/#54/#58 the curl argument and timeout constants -------------------------------------------
def test_curl_timeouts_and_flags_are_pinned():
    args = build_curl_args("POST", "https://h/x", {"A": "b"}, False, "o", "body", "hdr", curl="curl")
    assert args[args.index("--max-time") + 1] == "30"
    assert args[args.index("--connect-timeout") + 1] == "15"
    assert args[args.index("-D") + 1] == "hdr"
    i = args.index("Expect:")
    assert args[i - 1] == "-H" and args[args.index("--data-binary") + 1] == "@body"
    assert "-D" not in build_curl_args("GET", "https://h/x", {}, False, "o", curl="curl")
    assert "Expect:" not in build_curl_args("GET", "https://h/x", {}, False, "o", curl="curl")
    # the hard backstop outlives curl's own --max-time
    timeout = inspect.signature(make_curl_sso_transport).parameters["timeout"].default
    assert timeout == 40 and timeout > 30


# --- #42 an undecodable header byte must not break the response ---------------------------------------------
def test_header_file_with_invalid_utf8_is_still_parsed(monkeypatch):
    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        with open(args[args.index("-D") + 1], "wb") as f:
            f.write(b"HTTP/1.1 201 Created\r\nLocation: /documents/x\r\nX-Bad: \xff\xfe\r\n\r\n")
        proc = FakeProc(0, status=b"201 0.1 2", body=b"")
        proc.attach(args, stdout, stderr)
        return proc
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    res = make_curl_sso_transport(curl="curl")("POST", "https://h/x", {}, b"{}")
    assert res.status == 201 and res.headers["location"] == "/documents/x"


# --- #47/#57 an empty body is still sent as a body; curl never reads our stdin ----------------------------------
def test_empty_body_is_sent_as_body_and_stdin_is_devnull(monkeypatch):
    seen = {}

    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        seen.update(args=args, stdin=stdin)
        proc = FakeProc(0, status=b"204 0.1 0")
        proc.attach(args, stdout, stderr)
        return proc
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    make_curl_sso_transport(curl="curl")("PUT", "https://h/x", {}, b"")
    assert "--data-binary" in seen["args"] and seen["stdin"] is subprocess.DEVNULL
    make_curl_sso_transport(curl="curl")("GET", "https://h/x", {}, None)
    assert "--data-binary" not in seen["args"]


# --- #62 IPv6 loopback ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("url,expected", [("https://[::1]:1", True), ("https://[::1]/x", True),
                                          ("https://localhost:1", True), ("https://[::2]:1", False)])
def test_is_loopback_ipv6(url, expected):
    assert is_loopback(url) is expected


# --- #77 ... #79 backup name: see test_datev_r6_backup.py -----------------------------------------------------

# --- #99/#100/#101/#103 payload -----------------------------------------------------------------------------------
def _payload(**kw):
    base = dict(file_id=5, client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d", user_guid="0b0b0b0b-0000-4000-8000-0000000000ee", created="2026-01-01T00:00:00")
    base.update(kw)
    return build_create_payload(**base)


def test_payload_optional_fields_zero_and_empty():
    p = _payload(folder_id=1, register_id=1)
    assert p["folder"] == {"id": 1} and p["register"] == {"id": 1}
    # Round 8 (R8-8): 0 IS accepted for folder_id/register_id. Evidence level: NONE either way (the docs
    # only show 177 / 461; neither "0 is a value" (round 6) nor "0 is no DATEV id" (round 7) is backed by a
    # spec or a live answer). Only the CERTAINLY invalid is rejected (bool, float, negative, > int64,
    # non-ASCII digits); the placements come from the server's own list, and a wrong 0 costs at worst a 400.
    assert _payload(folder_id=0)["folder"] == {"id": 0}
    assert _payload(register_id=0)["register"] == {"id": 0}
    assert _payload(folder_id="0")["folder"] == {"id": 0}
    p = _payload(receipt_date="", fiscal_year="", fiscal_month="")
    assert "receipt_date" not in p and "year" not in p and "month" not in p
    with pytest.raises(DatevError):                                     # month without year (R8-5)
        _payload(fiscal_year="", fiscal_month=3)
    p = _payload(fiscal_year=2024, fiscal_month="")
    assert p["year"] == 2024 and "month" not in p
    assert _payload()["structure_items"][0]["type"] == 1
    assert "folder" not in _payload() and "register" not in _payload()


# --- #105/#107 who has the document checked out ---------------------------------------------------------------------
def test_checkout_label_cases():
    assert checkout_label({"checked_out": False, "checkout_user": {"name": "A"},
                           "checkout_computer": "WTS"}) == "A (WTS)"   # round 20: fields, not the flag
    assert checkout_label({"checked_out": False}) is None
    assert checkout_label({"checked_out": True, "checkout_computer": " WTS (U1) "}) == "WTS (U1)"
    assert checkout_label({"checked_out": True, "checkout_user": {"name": "Anna"}}) == "Anna"
    assert checkout_label({"checked_out": True, "checkout_user": {"name": "Anna"},
                           "checkout_computer": "PC1"}) == "Anna (PC1)"
    assert checkout_label({"checked_out": True}) is None
    assert checkout_label(None) is None


# --- #112 a missing change timestamp equals an empty one ---------------------------------------------------------------
def test_missing_and_empty_change_timestamp_are_equal():
    kw = dict(user_confirmed=True, checked_out_by_other_now=False, opened_sha256="h", remote_sha256="h")
    # r18 I3: a missing/empty stamp is "no baseline" -> never OK (was: equal)
    assert decide_save_back(open_change_dt=None, remote_change_dt="", **kw) != OK
    assert decide_save_back(open_change_dt="", remote_change_dt=None, **kw) != OK
    assert decide_save_back(open_change_dt=None, remote_change_dt="x", **kw) != OK


# --- #113 file_id 0 is "present" for is_connected (valid_provenance is the strict one) ------------------------------------
def test_is_connected_accepts_a_zero_file_id():
    assert is_connected({"doc_guid": GUID, "file_id": 0}) is True
    assert is_connected({"doc_guid": GUID, "file_id": None}) is False
    assert is_connected({"doc_guid": "", "file_id": 1}) is False


# --- #116 the checkout path GUID must be a whole GUID ---------------------------------------------------------------------
@pytest.mark.parametrize("path", [rf"C:\x\{GUID}junk\123", rf"C:\x\junk{GUID}\123",
                                  rf"C:\x\{GUID}junk\123\Rechnung"])
def test_parse_checkout_path_rejects_a_guid_with_junk(path):
    assert parse_checkout_path(path) == {}


def test_parse_checkout_path_still_accepts_both_shapes():
    assert parse_checkout_path(rf"C:\x\{GUID}\123.pdf") == {"doc_guid": GUID, "file_id": 123}
    assert parse_checkout_path(rf"C:\x\{GUID}\123\Rechnung") == {"doc_guid": GUID, "file_id": 123}


# --- #120 an empty query value is kept; None is dropped -------------------------------------------------------------------
def test_build_url_keeps_empty_query_values_and_drops_none():
    url = build_url(BASE, ENDPOINTS["documents"][1], query={"a": "", "b": None, "c": 0})
    assert url.endswith("/documents?a=&c=0")


# --- #123 a failing diag hook is swallowed (every Exception) ---------------------------------------------------------------
@pytest.mark.parametrize("exc", [RuntimeError("x"), OSError("y"), KeyError("z"), ValueError("v")])
def test_diag_swallows_every_hook_exception(exc):
    def hook(msg):
        raise exc
    _log.set_diag(hook)
    try:
        _log.diag("breadcrumb")               # must not raise
    finally:
        _log.set_diag(None)


def test_diag_forwards_to_the_hook_and_is_a_noop_without_one():
    got = []
    _log.set_diag(got.append)
    try:
        _log.diag("a")
    finally:
        _log.set_diag(None)
    _log.diag("b")
    assert got == ["a"]


# --- #124 parentheses and backslashes in the synthetic PDF text are escaped -----------------------------------------------------
def test_synthetic_pdf_escapes_pdf_string_delimiters():
    b = make_test_pdf("a(b)c\\d")
    assert rb"(a\(b\)c\\d)" in b


# --- R6-9: the urllib transport closes the HTTPError it handles (no ResourceWarning) ------------------------------------------
class _Redirect(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(302 if self.path == "/r" else 404)
        self.send_header("Location", "/t")
        self.end_headers()
        self.wfile.write(b"body")


@pytest.mark.parametrize("path,status", [("/r", 302), ("/x", 404)])
def test_urllib_transport_does_not_leak_the_http_error(path, status):
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Redirect)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            res = make_urllib_transport()("GET", f"http://127.0.0.1:{srv.server_port}{path}", {}, None)
            gc.collect()
    finally:
        srv.shutdown()
        srv.server_close()
    assert res.status == status and res.body == b"body"
    assert [w for w in caught if issubclass(w.category, ResourceWarning)] == []
