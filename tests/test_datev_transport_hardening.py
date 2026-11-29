# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Transport hardening (audit r1): D-1 fd/temp-file leaks, D-7 header case, D-4 redirects."""
import glob
import http.server
import os
import stat
import sys
import tempfile
import threading

import pytest

from datev import transport
from datev.transport import make_curl_sso_transport, make_urllib_transport

posix_only = pytest.mark.skipif(not os.path.isdir("/proc/self/fd") or sys.platform == "win32",
                                reason="needs /proc/self/fd and a POSIX shell")

FAKE_CURL = """#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift;; esac; shift; done
printf 'BODY' > "$out"; printf 200
"""


def _fake_curl(tmp_path):
    p = tmp_path / "fakecurl.sh"
    p.write_text(FAKE_CURL)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return str(p)


@pytest.fixture(autouse=True)
def _private_tempdir(tmp_path, monkeypatch):
    """R10-2: the leftover checks must only see THIS test's temp files, never those of another
    process sharing the system temp dir (parallel CI / pytest-xdist)."""
    d = tmp_path / "systmp"
    d.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(d))
    return d


def _leftovers():
    return set(glob.glob(os.path.join(tempfile.gettempdir(), "datevprobe_*")))


@posix_only
def test_curl_transport_does_not_leak_fds(tmp_path):
    t = make_curl_sso_transport(curl=_fake_curl(tmp_path))
    t("POST", "https://h/x", {}, b"x")  # warm up
    n0 = len(os.listdir("/proc/self/fd"))
    for _ in range(20):
        assert t("POST", "https://h/x", {}, b"PDF").status == 200
    assert len(os.listdir("/proc/self/fd")) - n0 == 0


@posix_only
def test_curl_transport_closes_every_mkstemp_fd(tmp_path, monkeypatch):
    """Every fd handed out by mkstemp is closed (the Windows os.remove failure cause)."""
    opened, closed = [], []
    real_mkstemp, real_close = tempfile.mkstemp, os.close

    def mk(*a, **k):
        fd, p = real_mkstemp(*a, **k)
        opened.append(fd)
        return fd, p

    monkeypatch.setattr(transport.tempfile, "mkstemp", mk)
    monkeypatch.setattr(transport.os, "close", lambda fd: (closed.append(fd), real_close(fd))[1])
    make_curl_sso_transport(curl=_fake_curl(tmp_path))("GET", "https://h/x", {}, None)
    assert opened and set(opened) <= set(closed)


@posix_only
def test_curl_transport_cleans_up_when_body_write_fails(tmp_path):
    before = _leftovers()
    t = make_curl_sso_transport(curl=_fake_curl(tmp_path))
    with pytest.raises(TypeError):
        t("POST", "https://h/x", {}, "not-bytes")
    assert _leftovers() - before == set()


@posix_only
def test_curl_transport_removes_temp_files_after_success(tmp_path):
    before = _leftovers()
    make_curl_sso_transport(curl=_fake_curl(tmp_path))("POST", "https://h/x", {}, b"x")
    assert _leftovers() - before == set()


class _H(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/target")
            self.end_headers()
            return
        _H.seen.append(self.path)
        self.send_response(201)
        self.send_header("LoCaTiOn", "/documents/abc")
        self.end_headers()


@pytest.fixture
def server():
    _H.seen = []
    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()          # release the listening socket (else a ResourceWarning)


def test_urllib_transport_header_keys_are_lowercase(server):
    res = make_urllib_transport()("GET", server + "/x", {}, None)
    assert res.headers.get("location") == "/documents/abc"
    assert all(k == k.lower() for k in res.headers)


def test_urllib_transport_does_not_follow_redirects(server):
    res = make_urllib_transport()("GET", server + "/redir", {"Authorization": "Basic x"}, None)
    assert res.status == 302
    assert _H.seen == []  # the redirect target was never requested
