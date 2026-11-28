# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 5 (R5-1 .. R5-3) + the four mutation-gap tests: connect-phase timeout is
DatevNotSent, trailing-dot FQDN, odd ``-w`` output, fd close on Popen failure, backslash / Cf in
the base_url, the DatevNotSent.status contract."""
import builtins
import os
import re
import shutil
import socket
import subprocess
import sys
import time

import pytest

from datev import config, transport
from datev.client import DatevConnectClient
from datev.config import validate_base_url
from datev.transport import (WRITE_OUT, build_curl_args, make_curl_sso_transport,
                             parse_write_out)
from datev.types import DatevConfig, DatevError, DatevMaybeCreated, DatevNotSent

from test_datev_r4 import FakeProc, _patch_popen

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(transport.time, "sleep", lambda s: None)


def _call(method="POST", body=b"{}"):
    return make_curl_sso_transport(curl="curl")(method, "https://h/x", {}, body)


# --- R5-1: -w format + parse ----------------------------------------------------------------------
def test_write_out_format_and_args():
    assert WRITE_OUT == "%{http_code} %{time_appconnect} %{size_upload}"
    args = build_curl_args("GET", "https://h/x", {}, False, "o", curl="curl")
    assert args[args.index("-w") + 1] == WRITE_OUT


@pytest.mark.parametrize("text,expected", [
    ("200 0.012345 123", (200, 0.012345, 123.0)),
    ("201 0.5 0", (201, 0.5, 0.0)),
    ("000 0.000000 0", (0, 0.0, 0.0)),
    ("000 0.000000 0.000", (0, 0.0, 0.0)),            # older curl prints size_upload as a float
    ("200", (200, None, None)),                        # legacy / fake: status only
    ("200\n", (200, None, None)),
    ("  404 0.1 5  ", (404, 0.1, 5.0)),
    ("", (0, None, None)),
    ("   ", (0, None, None)),
    ("20", (0, None, None)),                           # partial line: not a status
    ("2000 0 0", (0, 0.0, 0.0)),                        # four digits: garbage, not "last 3"
    ("abc", (0, None, None)),
    ("200 x 0", (200, None, 0.0)),                     # unparseable field -> None (conservative)
    ("200 0.1", (200, 0.1, None)),
    ("200 nan 0", (200, None, 0.0)),
    ("200 inf 0", (200, None, 0.0)),
    ("200 -1 0", (200, None, 0.0)),
    ("000 0 0 extra tokens", (0, 0.0, 0.0)),
])
def test_parse_write_out(text, expected):
    assert parse_write_out(text) == expected


@pytest.mark.parametrize("method", ["POST", "PUT", "GET"])
def test_rc28_before_tls_handshake_is_not_sent(monkeypatch, method):
    _patch_popen(monkeypatch, FakeProc(28, status=b"000 0.000000 0",
                                       err=b"curl: (28) Failed to connect"))
    with pytest.raises(DatevNotSent) as ei:
        _call(method, b"x" if method != "GET" else None)
    assert ei.value.status is None


@pytest.mark.parametrize("status", [b"000 0.012000 120", b"000 0.012000 0", b"000 0.000000 5",
                                    b"000", b"", b"garbage", b"000 abc 0", b"000 0.000000",
                                    b"000 0.000000 x", b"000 nan 0"])
def test_rc28_after_connect_or_unknown_stays_maybe_sent(monkeypatch, status):
    _patch_popen(monkeypatch, FakeProc(28, status=status, err=b"curl: (28) timed out"))
    with pytest.raises(DatevError) as ei:
        _call("POST")
    assert not isinstance(ei.value, DatevNotSent)


@pytest.mark.parametrize("rc", [52, 55, 56, 18, 92, 99])
def test_only_exit_28_can_be_promoted_to_not_sent(monkeypatch, rc):
    """Zero timings with any other exit code (e.g. an empty reply) stay maybe-sent."""
    _patch_popen(monkeypatch, FakeProc(rc, status=b"000 0.000000 0", err=b"curl: boom"))
    with pytest.raises(DatevError) as ei:
        _call("POST")
    assert not isinstance(ei.value, DatevNotSent)


def test_create_document_after_connect_timeout_is_not_maybe_created(monkeypatch):
    _patch_popen(monkeypatch, FakeProc(28, status=b"000 0.000000 0"))
    c = DatevConnectClient(CFG, make_curl_sso_transport(curl="curl"))
    with pytest.raises(DatevNotSent) as ei:
        c.create_document({})
    assert not isinstance(ei.value, DatevMaybeCreated)


def test_create_document_after_post_timeout_is_maybe_created(monkeypatch):
    _patch_popen(monkeypatch, FakeProc(28, status=b"000 0.010000 300"))
    c = DatevConnectClient(CFG, make_curl_sso_transport(curl="curl"))
    with pytest.raises(DatevMaybeCreated):
        c.create_document({})


def test_get_connect_timeout_is_retried_once_then_not_sent(monkeypatch):
    calls = []

    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        calls.append(1)
        p = FakeProc(28, status=b"000 0.000000 0")
        p.attach(args, stdout, stderr)
        return p
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    with pytest.raises(DatevNotSent):
        _call("GET", None)
    assert len(calls) == 2


# --- -w output that is empty / odd: every consumer of the parsed status ----------------------------
@pytest.mark.parametrize("status", [b"", b"   ", b"\n", b"000 0.000000 0", b"20", b"xyz",
                                    b"\xff\xfe"])
@pytest.mark.parametrize("rc", [0, 7, 56])
def test_no_usable_status_is_an_error_never_a_response(monkeypatch, status, rc):
    """curl died before printing / partial line / 000: never an HttpResponse."""
    _patch_popen(monkeypatch, FakeProc(rc, status=status, err=b"curl: boom"))
    with pytest.raises(DatevError) as ei:
        _call("POST")
    assert isinstance(ei.value, DatevNotSent) == (rc == 7)
    assert "curl" in str(ei.value)


def test_status_with_appconnect_and_nonzero_rc_post_is_still_a_response(monkeypatch):
    """POST 201 + curl 18 (partial body): the parser of the body decides (unchanged behaviour)."""
    _patch_popen(monkeypatch, FakeProc(18, status=b"201 0.010000 300", body=b"{"))
    assert _call("POST").status == 201


def test_new_format_get_ok_and_truncated(monkeypatch):
    _patch_popen(monkeypatch, FakeProc(0, status=b"200 0.020000 0", body=b"ok"))
    assert _call("GET", None).body == b"ok"
    _patch_popen(monkeypatch, FakeProc(18, status=b"200 0.020000 0", body=b"o"))
    with pytest.raises(DatevError) as ei:
        _call("GET", None)
    assert not isinstance(ei.value, DatevNotSent)


# --- real curl: the exact -w text of THIS platform's curl (runs on the Windows CI job) -------------
def _real_curl():
    if sys.platform == "win32":
        p = transport.system32_exe("curl.exe")
        return p if os.path.exists(p) else None
    return shutil.which("curl")


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.mark.skipif(_real_curl() is None, reason="no curl available")
def test_real_curl_write_out_is_parsed_and_refused_connect_is_not_sent(tmp_path):
    curl = _real_curl()
    url = f"https://127.0.0.1:{_closed_port()}/x"
    out = tmp_path / "o"
    args = build_curl_args("POST", url, {}, True, str(out), curl=curl)
    r = subprocess.run(args + ["--data-binary", "x"], capture_output=True, text=True)
    assert r.returncode == 7
    assert re.fullmatch(r"000 \d+(\.\d+)? \d+(\.\d+)?", r.stdout.strip()), r.stdout
    assert parse_write_out(r.stdout) == (0, 0.0, 0.0)
    with pytest.raises(DatevNotSent):
        make_curl_sso_transport(allow_self_signed=True, curl=curl)("POST", url, {}, b"x")


@pytest.mark.skipif(_real_curl() is None or sys.platform == "win32",
                    reason="full-backlog connect timeout is POSIX loopback behaviour")
def test_real_curl_connect_phase_timeout_is_not_sent(monkeypatch):
    """A listener whose backlog is full: curl rc 28 'Failed to connect', nothing was sent."""
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(0)
    port = ls.getsockname()[1]
    fill = []
    for _ in range(6):
        c = socket.socket()
        c.setblocking(False)
        try:
            c.connect(("127.0.0.1", port))
        except BlockingIOError:
            pass
        fill.append(c)
    time.sleep(0.3)
    real = transport.build_curl_args

    def quick(*a, **k):                      # same args, 1 s instead of 15 s connect timeout
        args = real(*a, **k)
        args[args.index("--connect-timeout") + 1] = "1"
        return args
    monkeypatch.setattr(transport, "build_curl_args", quick)
    try:
        probe = subprocess.run([_real_curl(), "-sS", "-k", "--connect-timeout", "1", "-o",
                                os.devnull, f"https://127.0.0.1:{port}/"],
                               capture_output=True, text=True)
        if probe.returncode != 28:
            pytest.skip(f"this kernel does not stall the connect (rc {probe.returncode})")
        with pytest.raises(DatevNotSent):
            make_curl_sso_transport(allow_self_signed=True, curl=_real_curl())(
                "POST", f"https://127.0.0.1:{port}/x", {}, b"abc")
    finally:
        for c in fill:
            c.close()
        ls.close()


# --- R5-2: trailing-dot FQDN ----------------------------------------------------------------------
@pytest.mark.parametrize("raw,out", [
    ("https://srv.corp.local.", "https://srv.corp.local."),
    ("https://srv.corp.local.:58452", "https://srv.corp.local.:58452"),
    ("https://srv.", "https://srv."),
    ("https://SRV.Local.:1", "https://SRV.Local.:1"),
])
def test_trailing_dot_fqdn_is_accepted(raw, out):
    assert validate_base_url(raw) == out


@pytest.mark.parametrize("raw", ["https://srv.local..", "https://srv.local..:58452", "https://.",
                                 "https://.:1", "https://..", "https://a..b.", "https://.a."])
def test_only_one_trailing_dot_is_tolerated(raw):
    with pytest.raises(DatevError):
        validate_base_url(raw)


def test_dms_base_url_keeps_a_trailing_dot_host():
    got = config.dms_base_url({"base_url": "https://srv.corp.local.:58452/x"})
    assert got.startswith("https://srv.corp.local.:58452/")


# --- mutation gaps ----------------------------------------------------------------------------------
def test_popen_failure_closes_status_and_stderr_files(monkeypatch):
    opened = []
    real_open = builtins.open

    def rec(path, mode="r", *a, **k):
        f = real_open(path, mode, *a, **k)
        opened.append(f)
        return f
    monkeypatch.setattr(transport, "open", rec, raising=False)

    def popen(*a, **k):
        raise OSError("no curl")
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    with pytest.raises(DatevNotSent):
        _call("POST")
    assert len(opened) >= 3                         # body, status, stderr
    assert all(f.closed for f in opened)


@pytest.mark.parametrize("raw", ["https://srv.local/a\\b", "https://srv.local\\",
                                 "https://srv.local:1/\\", "https://srv\\@evil", "https://a\\b"])
def test_backslash_is_rejected(raw):
    with pytest.raises(DatevError):
        validate_base_url(raw)


@pytest.mark.parametrize("ch", ["​", "‎", "‮", "⁠", "﻿", "­"])
def test_format_characters_are_rejected_everywhere(ch):
    for raw in (f"https://srv{ch}.local", f"https://srv.local/{ch}", f"https://srv.local:1/x{ch}y"):
        with pytest.raises(DatevError):
            validate_base_url(raw)


def test_not_sent_status_is_always_none():
    assert DatevNotSent("x", status=500).status is None
    assert DatevNotSent("x", 500, "body").status is None
