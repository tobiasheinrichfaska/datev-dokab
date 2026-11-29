# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 16: one deterministic assertion per REAL survivor of the round-16 mutation run (175 fresh AST mutants, 39
survived; each test below was shown to kill its mutation in a COPY of the tree, see the CHANGELOG).

Pinned: M1 the default ``domain_id`` of ``build_create_payload`` (1) · M2 the ``raw_body`` key of
``update_structure_item`` · M3 the PUT ``Content-Type`` · M4 ``connect(settings=None)`` · M5 a ``null`` document body in
``writeback`` (conflict_content, not error) · M6 the urllib default timeout (30) · M7 ``ftps`` in the URL hint, an
embedded IPv4 in a bracketed IPv6 host, and the resolve-failed / users fallbacks catching ANY Exception.

Equivalent survivors, justified (not pinned as behaviour): ``inapp._checked_date`` clock check (Python 3.14's
``fromisoformat`` already rejects the same values) and ``<= 59`` -> ``<= 60`` (``fromisoformat`` rejects ``:60``) ·
``config`` line-180 ``raise`` removed (the next whitespace/Cc check refuses the same input, message only) · ``<32`` ->
``<=32`` (a space is refused by the next check) · the ``Zl`` / ``Zp`` categories (``str.isspace`` is already true) ·
``x or x`` forms in ``inapp`` (only a ``None`` case, which gets the same refusal) · the fallback document name ``"doc"`` ·
``capture_provenance`` ``get_document(...) or {}`` without the default (the ``except Exception: pass`` around it
yields the same baseline) · all message / log / docstring string mutants."""
import pytest

from datev import config, inapp
from datev.client import DatevConnectClient
from datev.config import _safe_host, _url_hint
from datev.inapp import DatevService, build_create_payload, sha256
from datev.types import DatevConfig, HttpResponse

import test_datev_inapp as ti
from test_datev_inapp import FakeClient

BASE = "https://h/datev/api/dms/v2"
G1 = "0c0c0c0c-0000-4000-8000-00000000000c"
G2 = "0b0b0b0b-0000-4000-8000-0000000000ee"


# --- M1 the default domain is 1 --------------------------------------------------------------------------------

def test_the_default_domain_of_a_create_payload_is_one():
    p = build_create_payload(file_id=1, client_guid=G1, description="d", user_guid=G2)
    assert p["domain"] == {"id": 1}
    assert build_create_payload(file_id=1, client_guid=G1, description="d", user_guid=G2, domain_id=7)["domain"] == {"id": 7}


# --- M2/M3 update_structure_item: raw_body + the PUT content type -----------------------------------------------

def test_update_structure_item_returns_the_raw_body_and_sends_json_content_type():
    seen = []

    def tr(method, url, headers, body=None):
        seen.append((method, url, dict(headers), body))
        return HttpResponse(200, {}, b'{"ok": true}')
    out = DatevConnectClient(DatevConfig(BASE), tr).update_structure_item(GUID_DOC, 5, 6)
    assert out == {"http_status": 200, "raw_body": '{"ok": true}'}
    method, _, headers, body = seen[0]
    assert method == "PUT" and headers["Content-Type"] == "application/json"
    assert body == b'{"id": 5, "document_file_id": 6}'


GUID_DOC = ti.GUID


# --- M4 connect() without settings -------------------------------------------------------------------------------

def test_connect_without_settings_uses_the_file_or_default_base(monkeypatch):
    from datev import transport
    urls = []

    def fake_transport(allow_self_signed=False, **kw):
        def tr(method, url, headers, body=None):
            urls.append(url)
            return HttpResponse(200, {}, b'{"feature": "DokAB"}')
        return tr
    monkeypatch.setattr(config, "load_config", lambda *a, **k: {})
    monkeypatch.setattr(transport, "make_curl_sso_transport", fake_transport)
    svc = DatevService.connect(my_sid="S-1-5-21-1")           # settings=None, client=None
    assert svc.feature == "DokAB"
    assert urls == [config.DEFAULT_BASE + config.DMS_PATH + "/info"]


# --- M5 a null document body is an empty document, not an error ---------------------------------------------------

def test_a_null_document_body_in_writeback_is_an_error_nothing_written():
    class NullDoc(FakeClient):
        def get_document(self, doc_id):
            return None
    client = NullDoc(file_bytes=b"%PDF changed on the server",
                     structure_items=[{"id": 9085409, "document_file_id": 9085411}])
    prov = {"doc_guid": ti.GUID, "file_id": 9085411, "structure_item_id": 9085409}
    baseline = {"open_change_dt": None, "was_checked_out_at_open": False, "opened_sha256": sha256(b"%PDF original")}
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["verdict"] == "error" and client.puts == []   # r18 W1: null doc = no usable state


# --- M6 urllib default timeout ------------------------------------------------------------------------------------

def test_the_default_urllib_timeout_is_thirty_seconds(monkeypatch):
    from datev import transport
    timeouts = []

    class Resp:
        status = 200
        headers = {}

        def read(self, n=-1):
            return b""

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class Opener:
        def open(self, req, timeout=None):
            timeouts.append(timeout)
            return Resp()
    monkeypatch.setattr(transport.urllib.request, "build_opener", lambda *a: Opener())
    transport.make_urllib_transport()("GET", "https://h/x", {}, None)
    transport.make_urllib_transport(timeout=7)("GET", "https://h/x", {}, None)
    assert timeouts == [30, 7]


# --- M7 hints and fallbacks ---------------------------------------------------------------------------------------

def test_an_ftps_scheme_is_kept_in_the_url_hint():
    assert _url_hint("ftps://user:pw@host.example/p") == "ftps://host.example"
    assert "pw" not in _url_hint("ftps://user:pw@host.example/p")


def test_a_bracketed_ipv6_host_may_embed_an_ipv4():
    assert _safe_host("[::ffff:1.2.3.4]") == "[::ffff:1.2.3.4]"
    assert _safe_host("[::g]") is None


@pytest.mark.parametrize("exc", [RuntimeError("x"), ValueError("x"), KeyError("x"), TypeError("x"), AttributeError("x")])
def test_a_failing_structure_lookup_or_user_list_degrades_instead_of_raising(exc):
    client = FakeClient()

    def boom(*a, **k):
        raise exc
    client.list_structure_items = boom
    client.list_users = boom
    svc = DatevService(client)
    prov, _ = svc.capture_provenance(r"C:\x\%s\9085411" % ti.GUID, b"%PDF")
    assert prov["structure_item_id"] is None
    assert svc._safe_users() == []
