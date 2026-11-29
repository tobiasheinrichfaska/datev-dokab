# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 10 (R10-1): with ``--negotiate`` curl sends an unauthenticated probe (401) first and
``-w %{http_code}`` keeps that EARLIER status when the authenticated second leg then stalls / resets.
For a POST/PUT that must not read as "the server said no" (DatevAuthError): the authenticated request
may have been applied -> a plain DatevError (maybe sent) -> maybe_created / maybe_written."""
import pytest
from datev import transport
from datev.client import DatevConnectClient
from datev.transport import make_curl_sso_transport
from datev.inapp import DatevService
from datev.types import DatevConfig, DatevError, DatevMaybeCreated
from test_datev_inapp import _connected
from test_datev_r4 import FakeProc

def _run(monkeypatch, method, rc, status):
    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        p = FakeProc(rc, status=status, body=b"par"); p.attach(args, stdout, stderr); return p
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    return make_curl_sso_transport(curl="curl")(method, "https://h/x", {}, b"{}" if method != "GET" else None)

@pytest.mark.parametrize("method", ["POST", "PUT"])
@pytest.mark.parametrize("rc", [28, 52, 55, 56])
@pytest.mark.parametrize("code", [b"401", b"407"])
def test_stale_auth_status_after_abnormal_exit_is_a_maybe_sent_error(monkeypatch, method, rc, code):
    with pytest.raises(DatevError) as ei:
        _run(monkeypatch, method, rc, code + b" 0.1 2")
    assert type(ei.value) is DatevError

@pytest.mark.parametrize("code", [b"201", b"200", b"500", b"302", b"100", b"404"])
def test_other_status_with_abnormal_exit_on_post_is_returned(monkeypatch, code):
    assert _run(monkeypatch, "POST", 56, code + b" 0.1 2").status == int(code)

def test_clean_401_stays_a_response(monkeypatch):
    assert _run(monkeypatch, "POST", 0, b"401 0.1 2").status == 401

def test_create_document_becomes_maybe_created(monkeypatch):
    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        p = FakeProc(28, status=b"401 0.1 2"); p.attach(args, stdout, stderr); return p
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    c = DatevConnectClient(DatevConfig("https://h/datev/api/dms/v2"), make_curl_sso_transport(curl="curl"))
    with pytest.raises(DatevMaybeCreated):
        c.create_document({"x": 1})


def test_writeback_put_with_stale_401_is_maybe_written(monkeypatch, tmp_path):
    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        p = FakeProc(28, status=b"401 0.1 2"); p.attach(args, stdout, stderr); return p
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    real = DatevConnectClient(DatevConfig("https://h/datev/api/dms/v2"), make_curl_sso_transport(curl="curl"))
    client, prov, baseline = _connected()

    def put(*a, **k):
        return real.update_structure_item("1", "2", "3")
    client.update_structure_item = put
    res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=str(tmp_path))
    assert res["ok"] is False and res["verdict"] == "maybe_written"
