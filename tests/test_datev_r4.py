# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 4 (R4-1 .. R4-4) + the three mutation survivors: DatevNotSent, truncated GETs,
maybe_written, base_url policy."""
import json
import os
import subprocess
import tempfile

import pytest

import datev
from datev import config, transport
from datev.client import DatevConnectClient
from datev.inapp import DatevService
from datev.transport import CURL_NOT_SENT, make_curl_sso_transport
from datev.types import (DatevAuthError, DatevConfig, DatevError, DatevLicenseError,
                         DatevMaybeCreated, DatevNotSent, DatevUnparseableResponse, HttpResponse)

from test_datev_inapp import FakeClient, _connected

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")
GUID = "0a0a0a01-0000-4000-8000-000000000001"


class FakeProc:
    """Popen stand-in: writes the status/out files curl would have written, reports ``rc``."""

    def __init__(self, rc, status=b"", body=b"", err=b"", wait_raises=None):
        self.returncode = rc
        self._status, self._body, self._err = status, body, err
        self._wait_raises = list(wait_raises or [])
        self.kill_calls = 0
        self.wait_calls = []

    def attach(self, args, stdout, stderr):
        out = args[args.index("-o") + 1]
        with open(out, "wb") as f:
            f.write(self._body)
        stdout.write(self._status)
        stdout.flush()
        stderr.write(self._err)
        stderr.flush()

    def wait(self, timeout=None):
        self.wait_calls.append(timeout)
        if self._wait_raises:
            raise self._wait_raises.pop(0)
        return self.returncode

    def kill(self):
        self.kill_calls += 1


def _patch_popen(monkeypatch, proc):
    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        proc.attach(args, stdout, stderr)
        return proc
    monkeypatch.setattr(transport.subprocess, "Popen", popen)


def _call(method="GET", body=None):
    return make_curl_sso_transport(curl="curl")(method, "https://h/x", {}, body)


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(transport.time, "sleep", lambda s: None)


# --- R4-1: DatevNotSent ------------------------------------------------------------------------
@pytest.mark.parametrize("rc", sorted(CURL_NOT_SENT))
def test_curl_exit_before_send_is_not_sent(monkeypatch, rc):
    _patch_popen(monkeypatch, FakeProc(rc, err=b"curl: (x) boom"))
    with pytest.raises(DatevNotSent) as ei:
        _call("POST", b"{}")
    assert ei.value.status is None and "boom" in str(ei.value)


def test_not_sent_set_is_exactly_the_specified_codes():
    assert CURL_NOT_SENT == {1, 2, 3, 5, 6, 7, 35, 51, 53, 54, 58, 59, 60, 64, 66, 77,
                             80, 82, 83, 90, 91}


@pytest.mark.parametrize("rc", [28, 52, 55, 56, 18, 92, 99])
def test_curl_exit_after_send_stays_a_plain_maybe_sent_error(monkeypatch, rc):
    _patch_popen(monkeypatch, FakeProc(rc, err=b"curl: reset"))
    with pytest.raises(DatevError) as ei:
        _call("POST", b"{}")
    assert not isinstance(ei.value, DatevNotSent) and ei.value.status is None


@pytest.mark.parametrize("exc", [FileNotFoundError("curl.exe"), OSError("denied")])
def test_failure_before_popen_is_not_sent(monkeypatch, exc):
    def popen(*a, **k):
        raise exc
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    with pytest.raises(DatevNotSent):
        _call("POST", b"{}")


def test_temp_file_error_is_not_sent_and_leaks_nothing(monkeypatch):
    made = []
    real = tempfile.mkstemp

    def mk(prefix=""):
        if len(made) == 2:
            raise OSError("disk full")
        fd, p = real(prefix=prefix)
        made.append(p)
        return fd, p
    monkeypatch.setattr(transport.tempfile, "mkstemp", mk)
    with pytest.raises(DatevNotSent):
        _call()
    assert made and not any(os.path.exists(p) for p in made)


def test_python_timeout_kill_stays_maybe_sent(monkeypatch):
    p = FakeProc(None, wait_raises=[subprocess.TimeoutExpired("curl", 1)])
    _patch_popen(monkeypatch, p)
    with pytest.raises(DatevError) as ei:
        make_curl_sso_transport(curl="curl", timeout=1)("POST", "https://h/x", {}, b"x")
    assert not isinstance(ei.value, DatevNotSent) and "Zeitüberschreitung" in str(ei.value)


def _raising_client(exc):
    def tr(m, u, h, b=None):
        raise exc
    return DatevConnectClient(CFG, tr)


def test_create_document_reraises_not_sent_as_plain_error():
    with pytest.raises(DatevNotSent) as ei:
        _raising_client(DatevNotSent("refused")).create_document({})
    assert not isinstance(ei.value, DatevMaybeCreated)


def test_file_document_with_not_sent_raises_without_maybe_created():
    class C(FakeClient):
        def create_document(self, payload):
            raise DatevNotSent("refused")
    c = C()
    c.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]
    with pytest.raises(DatevNotSent):
        DatevService(c).file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")


def test_datev_not_sent_is_exported_and_a_datev_error():
    assert "DatevNotSent" in datev.__all__ and datev.DatevNotSent is DatevNotSent
    assert issubclass(DatevNotSent, DatevError)


# --- R4-2: truncated reads -----------------------------------------------------------------------
@pytest.mark.parametrize("rc", [18, 23, 28, 56])
def test_get_with_nonzero_exit_and_a_status_is_an_error(monkeypatch, rc):
    _patch_popen(monkeypatch, FakeProc(rc, status=b"200", body=b"%PDF part"))
    t = make_curl_sso_transport(curl="curl")
    with pytest.raises(DatevError, match=f"unvollständige Antwort \\(curl {rc}\\)"):
        # both attempts of with_get_retry fail -> the second error surfaces
        t("GET", "https://h/x", {}, None)


def test_truncated_get_is_retried_once_and_heals(monkeypatch):
    procs = [FakeProc(18, status=b"200", body=b"%PDF part"),
             FakeProc(0, status=b"200", body=b"%PDF full")]

    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        p = procs.pop(0)
        p.attach(args, stdout, stderr)
        return p
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    res = make_curl_sso_transport(curl="curl")("GET", "https://h/x", {}, None)
    assert res.status == 200 and res.body == b"%PDF full" and not procs


def test_head_nonzero_exit_is_an_error_too(monkeypatch):
    _patch_popen(monkeypatch, FakeProc(18, status=b"200"))
    with pytest.raises(DatevError):
        make_curl_sso_transport(curl="curl")("HEAD", "https://h/x", {}, None)


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_post_put_keep_the_status_the_server_sent(monkeypatch, method):
    _patch_popen(monkeypatch, FakeProc(18, status=b"201", body=b"{}"))
    res = _call(method, b"x")
    assert res.status == 201


def test_rc_zero_unchanged(monkeypatch):
    _patch_popen(monkeypatch, FakeProc(0, status=b"200", body=b"ok"))
    assert _call().body == b"ok"


def test_truncated_post_201_is_unparseable_not_complete(monkeypatch):
    _patch_popen(monkeypatch, FakeProc(18, status=b"201", body=b'{"id": "'))
    c = DatevConnectClient(CFG, make_curl_sso_transport(curl="curl"))
    with pytest.raises(DatevUnparseableResponse):
        c.create_document({})


# --- R4-3: writeback maybe_written -----------------------------------------------------------------
def _put_fails(exc, tmp_path):
    client, prov, baseline = _connected()

    def boom(*a, **k):
        raise exc
    client.update_structure_item = boom
    return client, DatevService(client).writeback(prov, baseline, b"%PDF edited",
                                                  backup_dir=str(tmp_path))


@pytest.mark.parametrize("exc", [DatevError("Zeitüberschreitung", None), DatevError("x", 500),
                                 DatevError("x", 502), DatevError("x", 599),
                                 OSError("reset"), TimeoutError("t")])
def test_put_failure_unknown_outcome_is_maybe_written(tmp_path, exc):
    client, res = _put_fails(exc, tmp_path)
    assert res["ok"] is False and res["verdict"] == "maybe_written"
    assert res["error"] == "DATEV hat die Änderung möglicherweise erhalten – in DATEV prüfen"
    assert res["new_file_id"] == client.new_file_id and res["backup_path"]
    assert len(client.uploaded) == 1                 # no auto-retry of the upload ...
    assert "provenance" not in res and "new_sha256" not in res


def test_put_is_not_retried(tmp_path):
    calls = []
    client, prov, baseline = _connected()

    def boom(*a, **k):
        calls.append(1)
        raise DatevError("t", None)
    client.update_structure_item = boom
    DatevService(client).writeback(prov, baseline, b"x")
    assert calls == [1]


@pytest.mark.parametrize("exc", [DatevError("bad", 400), DatevError("bad", 404),
                                 DatevError("bad", 409), DatevAuthError("401", 401),
                                 DatevLicenseError("lic", 500), DatevNotSent("refused"),
                                 DatevError("envelope", 200)])
def test_put_refusal_stays_error(tmp_path, exc):
    _, res = _put_fails(exc, tmp_path)
    assert res["verdict"] == "error" and res["ok"] is False and res["backup_path"]


def test_upload_failure_stays_error(tmp_path):
    client, prov, baseline = _connected()

    def boom(data):
        raise DatevError("t", None)
    client.upload_document_file = boom
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["verdict"] == "error"


# --- R4-4: base_url -----------------------------------------------------------------------------------
@pytest.mark.parametrize("bad", [
    "https://ho​st", "https://host ", "https://ho st", "https://host ", "https://host⁠",
    "https://host﻿", "https://host\x00", "https://host\x7f",
    "https://host%2f.evil.com", "https://host%5c", "https://good.com\\evil.com",
    "https://a..b", "https://host../", "https://-host", "https://ok.-bad.com", "https://host;x",
    "https://.host",
])
def test_validate_base_url_rejects(bad):
    with pytest.raises(DatevError):
        config.validate_base_url(bad)


@pytest.mark.parametrize("good,out", [
    ("https://srv_1.intra:58452", "https://srv_1.intra:58452"),
    ("https://localhost:58452", "https://localhost:58452"),
    ("https://127.0.0.1:58452", "https://127.0.0.1:58452"),
    ("https://[::1]:58452", "https://[::1]:58452"),
    ("https://[fe80::1]", "https://[fe80::1]"),
    ("https://your-datev-server:58452", "https://your-datev-server:58452"),
    ("https://Host.Example.com", "https://Host.Example.com"),
])
def test_validate_base_url_accepts(good, out):
    assert config.validate_base_url(good) == out


# --- mutation survivors ------------------------------------------------------------------------------------
@pytest.mark.parametrize("suffix", ["junk", "-1", "x", "0"])
def test_location_with_trailing_junk_after_a_guid_yields_no_id(suffix):
    c = DatevConnectClient(CFG, lambda m, u, h, b=None: HttpResponse(
        201, {"location": f"https://h/documents/{GUID}{suffix}"}, b""))
    res = c.create_document({})
    assert "location" in res and "id" not in res
    c2 = DatevConnectClient(CFG, lambda m, u, h, b=None: HttpResponse(
        201, {"location": f"https://h/documents/{GUID}"}, b""))
    assert c2.create_document({})["id"] == GUID


def _tracked_paths(monkeypatch):
    made = []
    real = tempfile.mkstemp

    def mk(prefix=""):
        fd, p = real(prefix=prefix)
        made.append(p)
        return fd, p
    monkeypatch.setattr(transport.tempfile, "mkstemp", mk)
    return made


def test_timeout_kills_curl_waits_again_and_removes_temp_files(monkeypatch):
    made = _tracked_paths(monkeypatch)
    p = FakeProc(None, wait_raises=[subprocess.TimeoutExpired("curl", 1)])
    _patch_popen(monkeypatch, p)
    with pytest.raises(DatevError, match="Zeitüberschreitung"):
        make_curl_sso_transport(curl="curl", timeout=1)("POST", "https://h/x", {}, b"x")
    assert p.kill_calls == 1
    assert p.wait_calls == [1, None]             # timed wait, then an untimed wait AFTER the kill
    assert len(made) == 5 and not any(os.path.exists(x) for x in made)


def test_base_exception_kills_curl_and_removes_temp_files(monkeypatch):
    made = _tracked_paths(monkeypatch)
    p = FakeProc(None, wait_raises=[KeyboardInterrupt()])
    _patch_popen(monkeypatch, p)
    with pytest.raises(KeyboardInterrupt):
        make_curl_sso_transport(curl="curl", timeout=1)("POST", "https://h/x", {}, b"x")
    assert p.kill_calls == 1 and p.wait_calls == [1, None]
    assert not any(os.path.exists(x) for x in made)


@pytest.mark.parametrize("status", [502, None, 500])
def test_maybe_created_result_carries_the_http_status(status):
    class C(FakeClient):
        def create_document(self, payload):
            raise DatevMaybeCreated("x", status, "b")
    c = C(new_file_id=4711)
    c.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000001", "active": True}]
    res = DatevService(c).file_document(b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="d")
    assert res["maybe_created"] is True and res["http_status"] == status
    assert res["file_id"] == 4711 and "created" not in res
