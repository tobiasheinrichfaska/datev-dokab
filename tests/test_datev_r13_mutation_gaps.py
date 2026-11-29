# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 13, R13-2: one deterministic assertion per real survivor of the round-13 mutation run
(150 AST mutants, 33 survived, 10 real).

Equivalent survivors, justified (not pinned as behaviour; 23): log/diag text and removed logger calls
(client 307 msg, inapp 503/492/497/750/447/371, config 69, _log 33) · error-message-only strings (client 209,
endpoints 42, inapp 193/196/200 labels, transport 259) · unused ``Accept`` defaults (client 97/130: every
caller passes ``accept``) · the duplicate ``feature = None`` (inapp 386/391: the except branch sets it again) ·
the transport ``body=None`` default (the client always passes ``body``) · the first operand of ``sid_match``
(inapp 730: the second operand and the equality decide) · ``settings=None`` default (``settings or {}``)."""
import os
import subprocess

import pytest

from datev import inapp, transport
from datev.client import DatevConnectClient
from datev.config import is_loopback
from datev.inapp import DatevService, _same_id
from datev.synthetic_pdf import make_test_pdf
from datev.transport import make_curl_sso_transport, system32_exe
from datev.types import DatevConfig, HttpResponse

import test_datev_r4 as r4
from test_datev_inapp import FakeClient

GUID = "0a0a0a01-0000-4000-8000-000000000001"
GUID2 = "0b0b0b0b-0000-4000-8000-0000000000ee"
BASE = "https://h/datev/api/dms/v2"


def _spy(status=200, body=b"[]"):
    calls = []

    def tr(method, url, hdrs, b=None):
        calls.append((method, url, dict(hdrs)))
        return HttpResponse(status, {}, body)
    return DatevConnectClient(DatevConfig(BASE), tr), calls


def test_connect_with_an_injected_client_reports_the_feature():                                  # (a)
    svc = DatevService.connect(client=FakeClient(), my_sid="S-1-5-21-1")
    assert svc.feature == "DokAb"
    assert svc.status()["feature"] == "DokAb"


def test_list_domains_is_a_get_on_domains():                                               # (b)
    client, calls = _spy()
    client.list_domains()
    assert calls[0][0] == "GET" and calls[0][1] == f"{BASE}/domains"


def _record_popen(monkeypatch):
    seen = []

    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        seen.append(list(args))
        p = r4.FakeProc(0, status=b"200 0.1 0")
        p.attach(args, stdout, stderr)
        return p
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    return seen


def test_the_default_transport_verifies_tls_and_uses_the_system32_curl(monkeypatch):       # (c) + (h)
    monkeypatch.setenv("SystemRoot", "/winroot")
    seen = _record_popen(monkeypatch)
    make_curl_sso_transport()("GET", "https://h/x", {})
    args = seen[0]
    assert "-k" not in args
    assert args[0] == os.path.join("/winroot", "System32", "curl.exe") == system32_exe("curl.exe")


def test_the_opt_in_transport_does_send_k(monkeypatch):
    seen = _record_popen(monkeypatch)
    make_curl_sso_transport(True, curl="curl")("GET", "https://h/x", {})
    assert "-k" in seen[0]


@pytest.mark.parametrize("url", ["https://[::1", "https://[", "https://[x]:1/"])
def test_an_unparseable_url_is_not_loopback(url):                                          # (d)
    assert is_loopback(url) is False
    assert is_loopback("https://localhost") is True


def test_list_documents_without_a_filter_sends_no_query():                                 # (e)
    client, calls = _spy()
    client.list_documents()
    assert calls[0][1] == f"{BASE}/documents"
    client.list_documents(filter="x eq 1", top=5)
    assert calls[1][1].startswith(f"{BASE}/documents?") and "top=5" in calls[1][1]


def test_file_document_success_carries_the_http_status():                                  # (f)
    res = DatevService(FakeClient(structure_items=[{"id": 7, "document_file_id": 9001}])).file_document(
        b"%PDF x", client_guid=GUID, description="d", user_guid=GUID2)
    assert res["ok"] is True and res["http_status"] == 201


def test_the_synthetic_pdf_content_stream_is_a_valid_text_operator_sequence():             # (g)
    pdf = make_test_pdf("Hallo")
    head, _, rest = pdf.partition(b"/Contents 4 0 R")
    obj4 = pdf.split(b"4 0 obj\n", 1)[1].split(b"\nendobj", 1)[0]
    length = int(obj4.split(b"/Length ", 1)[1].split(b" ", 1)[0])
    stream = obj4.split(b"stream\n", 1)[1].rsplit(b"\nendstream", 1)[0]
    assert len(stream) == length
    assert stream == b"BT /F1 14 Tf 72 720 Td (Hallo) Tj ET"
    assert b"/F1 5 0 R" in pdf and b"/BaseFont /Helvetica" in pdf
    assert pdf.startswith(b"%PDF-1.4\n") and pdf.rstrip().endswith(b"%%EOF")


def test_same_id_of_none_is_never_equal():                                                 # (i)
    assert _same_id(None, "None") is False
    assert _same_id("None", None) is False
    assert _same_id(None, None) is False
    assert _same_id(5, "5") is True


def test_current_user_sid_captures_whoami_bytes_not_text(monkeypatch):                           # (j)
    seen = {}

    class R:
        stdout = '"d\\u","S-1-5-21-1"'

    def run(*a, **k):
        seen.update(k)
        return R()
    monkeypatch.setattr(subprocess, "run", run)
    assert inapp._current_user_sid() == "S-1-5-21-1"
    # (R23-3) bytes are captured and decoded as ASCII by the caller, never text-decoded with the locale code page
    assert not seen.get("text") and seen["capture_output"] is True
