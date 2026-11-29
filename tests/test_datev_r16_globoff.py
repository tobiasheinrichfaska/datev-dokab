# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 16 (R16-2): without ``--globoff`` curl expands ``{a,b}`` / ``[1-3]`` in a URL and sends one request per
expansion (a POST was sent twice). ``build_curl_args`` now passes ``--globoff``. Pinned at the argv level and, where
``curl`` and ``openssl`` exist, against a real local TLS server that counts the requests it receives."""
import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from datev.transport import build_curl_args, make_curl_sso_transport
from datev.types import DatevConfig


def _args(url="https://h/x", method="GET"):
    return build_curl_args(method, url, {}, False, "/o", curl="curl")


def test_globoff_is_passed_so_curl_never_expands_braces_or_ranges():
    args = _args("https://h/{a,b}/[1-3]")
    assert "--globoff" in args
    assert args[-2:] == ["--url", "https://h/{a,b}/[1-3]"]


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "HEAD", "DELETE"])
def test_globoff_is_passed_for_every_method(method):
    assert "--globoff" in _args(method=method)


@pytest.mark.skipif(not (shutil.which("curl") and shutil.which("openssl")), reason="needs curl and openssl")
def test_a_braced_url_sends_exactly_one_request(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "1", "-subj", "/CN=127.0.0.1"], check=True, capture_output=True, timeout=60)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]
    seen, stop = [], threading.Event()

    def serve():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:        # timeout (poll the stop flag) or closed
                continue
            try:
                with ctx.wrap_socket(c, server_side=True) as t:
                    t.settimeout(5)
                    seen.append(t.recv(65536).split(b"\r\n", 1)[0])
                    t.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            except (OSError, ssl.SSLError):
                pass

    th = threading.Thread(target=serve)
    th.start()
    try:
        transport = make_curl_sso_transport(allow_self_signed=True, curl="curl")
        resp = transport("POST", f"https://127.0.0.1:{port}/{{a,b}}/documents", {}, b"{}")
    finally:
        stop.set()
        th.join(10)
        srv.close()
    assert resp.status == 200
    assert len(seen) == 1, seen
    assert seen[0].startswith(b"POST /")
