# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 7 (R7-7): regression tests for the nine mutation survivors (tests that could not fail)."""
import io
import json
import os
import ssl
import tempfile
import urllib.error
import urllib.request

import pytest

from datev import inapp, transport
from datev.client import DatevConnectClient
from datev.inapp import DatevService, _write_backup_atomic, pick_connection_user
from datev.provenance import provenance_stats
from datev.types import DatevConfig, HttpResponse

from test_datev_inapp import FakeClient

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")


# 1. os.close(fd) when os.fdopen fails
def test_backup_closes_the_raw_fd_when_fdopen_fails(tmp_path, monkeypatch):
    made, closed = [], []
    real_mkstemp, real_close = tempfile.mkstemp, os.close

    def mkstemp(*a, **k):
        fd, name = real_mkstemp(*a, **k)
        made.append(fd)
        return fd, name

    def close(fd):
        closed.append(fd)
        return real_close(fd)

    def fdopen(*a, **k):
        raise OSError(24, "Too many open files")
    monkeypatch.setattr(inapp.tempfile, "mkstemp", mkstemp)
    monkeypatch.setattr(inapp.os, "fdopen", fdopen)
    monkeypatch.setattr(inapp.os, "close", close)
    with pytest.raises(OSError):
        _write_backup_atomic(str(tmp_path / "b.pdf"), b"x")
    monkeypatch.undo()
    assert len(made) == 1 and closed == made                  # the very fd mkstemp returned
    with pytest.raises(OSError):                              # and it is really closed (EBADF)
        os.fstat(made[0])
    assert os.listdir(tmp_path) == []                         # no temp file left behind


# 2. active "" is inactive
def test_active_empty_string_is_inactive():
    users = [{"id": "a", "active": ""}, {"id": "b", "active": True}]
    assert pick_connection_user(users)["id"] == "b"
    assert pick_connection_user([{"id": "a", "active": ""}]) is None


# 3. list_placements filters by the domain id
class _Domains(FakeClient):
    def list_domains(self):
        return {"domains": [
            {"id": 1, "folders": [{"id": 10, "name": "D1-Ordner", "registers": []}]},
            {"id": "2", "folders": [{"id": 20, "name": "D2-Ordner", "registers": [{"id": 21, "name": "R"}]}]}]}


@pytest.mark.parametrize("domain_id,want", [(1, [10]), ("1", [10]), (2, [20]), ("2", [20])])
def test_list_placements_selects_the_requested_domain(domain_id, want):
    got = DatevService(_Domains()).list_placements(domain_id=domain_id)
    assert [f["id"] for f in got] == want


def test_list_placements_default_domain_is_the_first():
    assert [f["id"] for f in DatevService(_Domains()).list_placements()] == [10]


def test_list_placements_unknown_domain_falls_back_to_the_first():
    assert [f["id"] for f in DatevService(_Domains()).list_placements(domain_id=99)] == [10]


# 4. provenance_stats worst collisions
def test_provenance_stats_worst_collisions_are_exact():
    entries = [{"size": 1, "desc": "a", "name": "x"}, {"size": 1, "desc": "a", "name": "y"},
               {"size": 2, "desc": "a", "name": "z"}, {"size": 3, "desc": "b", "name": "w"},
               {"size": 4, "desc": "c", "name": "v"}]
    st = provenance_stats(entries)
    assert st["worst_size_collision"] == 2 and st["worst_title_collision"] == 3
    assert st["files"] == 5 and st["unique_size"] == 3 and st["unique_title"] == 2


# 5. resolve_client_guid returns the number
def test_resolve_client_guid_returns_the_number():
    tr = lambda m, u, h, b=None: HttpResponse(  # noqa: E731
        200, {}, json.dumps([{"id": "0c0c0c0c-0000-4000-8000-00000000000c", "number": "10001",
                              "name": "Alpha AG"}]).encode())
    got = DatevConnectClient(CFG, tr).resolve_client_guid(" 10001 ")
    assert got == {"guid": "0c0c0c0c-0000-4000-8000-00000000000c", "name": "Alpha AG",
                   "number": "10001"}


# 6. update_structure_item sends the revision comment
def _put_body(**kw):
    seen = []

    def tr(method, url, headers, body=None):
        seen.append((method, json.loads(body)))
        return HttpResponse(204, {}, b"")
    DatevConnectClient(CFG, tr).update_structure_item("0a0a0a01-0000-4000-8000-0000000000aa", 5, 7, **kw)
    return seen[0]


def test_update_structure_item_sends_the_revision_comment():
    method, body = _put_body(revision_comment="host-app")
    assert method == "PUT" and body == {"id": 5, "document_file_id": 7, "revision_comment": "host-app"}


def test_update_structure_item_without_a_comment_sends_none():
    assert _put_body()[1] == {"id": 5, "document_file_id": 7}
    assert _put_body(revision_comment="")[1] == {"id": 5, "document_file_id": 7}


# 7 + 9: the urllib transport (opener and TLS context captured, no network)
class _Handler(urllib.request.HTTPSHandler):
    contexts = []

    def __init__(self, context=None, **kw):
        _Handler.contexts.append(context)
        super().__init__(context=context, **kw)


@pytest.mark.parametrize("self_signed,mode,hostname", [
    (True, ssl.CERT_NONE, False), (False, ssl.CERT_REQUIRED, True)])
def test_urllib_transport_tls_policy(monkeypatch, self_signed, mode, hostname):
    _Handler.contexts = []
    monkeypatch.setattr(transport.urllib.request, "HTTPSHandler", _Handler)
    transport.make_urllib_transport(allow_self_signed=self_signed)
    ctx = _Handler.contexts[0]
    assert ctx.verify_mode == mode and ctx.check_hostname is hostname


def test_urllib_transport_closes_the_http_error(monkeypatch):
    closed = []

    class Err(urllib.error.HTTPError):
        def close(self):
            closed.append(True)
            super().close()

    class Opener:
        def open(self, req, timeout=None):
            raise Err(req.full_url, 503, "busy", {"X-A": "b"}, io.BytesIO(b"body"))
    monkeypatch.setattr(transport.urllib.request, "build_opener", lambda *a, **k: Opener())
    res = transport.make_urllib_transport()("POST", "https://h:1/x", {}, b"")   # POST: no retry
    assert res.status == 503 and res.body == b"body" and res.headers == {"x-a": "b"}
    assert closed == [True]


# 8. system32_exe honours %SystemRoot%
def test_system32_exe_uses_systemroot(monkeypatch, tmp_path):
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    assert transport.system32_exe("curl.exe") == os.path.join(str(tmp_path), "System32", "curl.exe")
    monkeypatch.delenv("SystemRoot")
    assert transport.system32_exe("curl.exe") == os.path.join(r"C:\Windows", "System32", "curl.exe")
