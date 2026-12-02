# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 24: R18 leftovers (redirect parsing, retry method validation, host/port pre-flight, URL hint, README)."""
import socket
import threading
from pathlib import Path

import pytest

import datev
import datev.transport as tr
from datev.client import DatevConnectClient
from datev.config import _url_hint
from datev.transport import make_urllib_transport, with_get_retry
from datev.types import DatevConfig, DatevError, DatevNotSent, HttpResponse

ROOT = Path(datev.__file__).parent.parent
CFG = DatevConfig(base_url="https://localhost:58452/datev/api/dms/v2", username="u", password="p")


@pytest.fixture
def redirector():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    srv.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            with c:
                c.settimeout(2)
                try:
                    data = b""
                    while b"\r\n\r\n" not in data:
                        data += c.recv(4096)
                    if data.startswith(b"POST"):
                        c.recv(4096)
                except OSError:
                    pass
                c.sendall(b"HTTP/1.1 302 Found\r\nLocation: http://[\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield srv.getsockname()[1]
    stop.set()
    t.join(2)
    srv.close()


# --- R18-1 -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_an_unparsable_redirect_location_is_returned_as_a_response(redirector, method):
    # urllib's stock http_error_302 runs urlparse(Location) BEFORE redirect_request: 'http://[' raised ValueError
    resp = make_urllib_transport()(method, f"http://127.0.0.1:{redirector}/x", {}, b"x" if method == "POST" else None)
    assert resp.status == 302 and resp.headers["location"] == "http://["


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_no_redirect_handler_declines_every_redirect_status(code):
    h = tr._NoRedirect()
    assert getattr(h, f"http_error_{code}")(None, None, code, "m", {}) is None


# --- R18-2 -----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("method", [5, None, b"GET", ["GET"]])
def test_with_get_retry_refuses_a_non_string_method_as_refused(method):
    calls = []
    call = with_get_retry(lambda *a: calls.append(a), sleep=lambda s: None)
    with pytest.raises(tr._Refused):
        call(method, "https://h/x", {})
    assert calls == []


# --- R18-4 -----------------------------------------------------------------------------------------------
BAD_HOSTS = ["http:///p", "http://:80/p", "http://h:0/p", "http://h:65536/p", "http://h:99999/p",
             "http://h:abc/p", "http://[::1/p"]


@pytest.mark.parametrize("url", BAD_HOSTS)
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("urllib_mode", [True, False])
def test_empty_host_or_bad_port_is_refused_before_io(url, method, urllib_mode):
    u = url if urllib_mode else url.replace("http://", "https://", 1)
    with pytest.raises(DatevNotSent) as ei:
        tr._validate_request(method, u, {}, urllib_mode=urllib_mode)
    assert "ungültige Adresse" in str(ei.value)


@pytest.mark.parametrize("url", ["http:///p", "http://:80/p"])
def test_a_post_without_host_never_reaches_the_network(url):
    with pytest.raises(DatevNotSent):
        make_urllib_transport()("POST", url, {}, b"x")


@pytest.mark.parametrize("url", ["https://h/p", "https://h:1/p", "https://h:65535/p", "http://127.0.0.1:8080/x",
                                 "https://[::1]:443/x", "https://u:p@h:443/x", "https://h?q=1"])
def test_valid_hosts_and_ports_pass(url):
    tr._validate_request("GET", url, {}, urllib_mode=True)
    tr._validate_request("GET", url.replace("http://", "https://", 1), {}, urllib_mode=False)


# --- G1 --------------------------------------------------------------------------------------------------
def test_url_hint_drops_a_host_with_a_secret_after_the_at_sign():
    assert _url_hint("https://u:p@good.Sup3r$ecret") == "<Zugangsdaten entfernt>"


# --- G2 --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("number", ["", "   ", True, None, 1.5, []])
def test_resolve_client_guid_rejects_empty_or_odd_numbers_without_a_request(number):
    calls = []

    def handler(method, url, headers, body):
        calls.append(url)
        return HttpResponse(200, {}, b"[]")

    with pytest.raises(DatevError, match="Ungültige Mandantennummer"):
        DatevConnectClient(CFG, handler).resolve_client_guid(number)
    assert calls == []


# --- R18-3 -----------------------------------------------------------------------------------------------
def test_readme_says_all_proxy_is_curl_only():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    start = text.index("Proxy environment variables")
    para = text[start:text.index("\n- **", start + 5)]
    assert "ALL_PROXY" in para and "curl only" in para
