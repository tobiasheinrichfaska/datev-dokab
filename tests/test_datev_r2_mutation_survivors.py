# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r2 mutation round: tests for the four mutants the suite did not kill (tests only):
urllib HTTPError header lowercasing, the 3xx upper bound, the envelope on ``error`` alone for
PUT and DELETE, and case-insensitive SID matching."""
import http.server
import threading

import pytest

from datev.client import DatevConnectClient
from datev.inapp import DatevService
from datev.transport import make_urllib_transport
from datev.types import DatevConfig, DatevError, HttpResponse

from test_datev_inapp import FakeClient

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")
GUID = "0a0a0a01-0000-4000-8000-000000000001"


def _client(status, body=b"", headers=None):
    return DatevConnectClient(
        CFG, lambda m, u, h, b=None: HttpResponse(status, headers or {}, body))


# --- M3b: HTTPError (4xx/5xx) path lowercases header keys -----------------------------------
class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(409)
        self.send_header("LoCaTiOn", "/documents/abc")
        self.send_header("X-MiXeD-Case", "v")
        self.end_headers()
        self.wfile.write(b"conflict")


def test_urllib_http_error_response_headers_are_lowercase():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = make_urllib_transport()("GET", f"http://127.0.0.1:{srv.server_port}/x", {}, None)
    finally:
        srv.shutdown()
        srv.server_close()
    assert res.status == 409 and res.body == b"conflict"
    assert res.headers.get("location") == "/documents/abc"
    assert all(k == k.lower() for k in res.headers)


# --- M5: the 3xx bound (303 and the last 3xx) -----------------------------------------------
@pytest.mark.parametrize("status", [301, 303, 307, 308, 399])
def test_3xx_bound_is_exclusive_of_400(status):
    with pytest.raises(DatevError, match="Weiterleitung"):
        _client(status).get_info()


def test_400_takes_the_normal_error_path_not_the_redirect_path():
    with pytest.raises(DatevError) as ei:
        _client(400, b'{"error_description":"kaputt"}').get_info()
    assert "Weiterleitung" not in str(ei.value) and ei.value.status == 400


# --- M6: the envelope is detected on ``error`` alone (PUT and DELETE) -----------------------
@pytest.mark.parametrize("call", [
    lambda c: c.update_structure_item(GUID, 1, 2),
    lambda c: c.delete_document(GUID),
])
@pytest.mark.parametrize("body", [b'{"error":"x"}', b'{"error_description":"x"}'])
def test_envelope_with_only_one_of_the_two_keys_is_a_failure(call, body):
    with pytest.raises(DatevError):
        call(_client(200, body))


# --- M22: SID comparison is case-insensitive ------------------------------------------------
def test_sid_match_is_case_insensitive_for_the_dms_id_signal():
    users = [{"id": "me", "active": True, "linked_windows_identity": {"value": "S-1-5-21-ABC"}}]
    svc = DatevService(FakeClient(users=users), my_sid="s-1-5-21-abc")
    doc = {"checked_out": True, "checkout_computer": "WTS (other)",
           "checkout_user": {"id": "me"}}
    assert svc._is_my_checkout(doc) is True
