# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 17 (R17-1, R17-3): the urllib transport (probe only) honours the same pre-flight contract as the curl one.

A bad URL / method / header value is refused as ``DatevNotSent`` BEFORE any I/O (nothing is sent, so a POST /documents
is a plain error, never ``DatevMaybeCreated``), and a deterministic refusal is never retried (R17-3, also for curl).
Errors raised AFTER the request may have left keep their maybe-sent meaning."""
import http.client
import socket
import threading

import pytest

import datev.transport as tr
from datev.client import DatevConnectClient
from datev.transport import make_curl_sso_transport, make_urllib_transport
from datev.types import DatevConfig, DatevError, DatevMaybeCreated, DatevNotSent


@pytest.fixture
def listener():
    """A loopback listener that records every connection (none may arrive for a refused request)."""
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(5)
    ls.settimeout(0.05)
    hits, stop = [], threading.Event()

    def accept():
        while not stop.is_set():
            try:
                c, _ = ls.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            hits.append(1)
            c.close()
    th = threading.Thread(target=accept, daemon=True)
    th.start()
    yield ls.getsockname()[1], hits
    stop.set()
    th.join(5)
    ls.close()


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(tr.time, "sleep", lambda s: None)


BAD_URLS = ["http://127.0.0.1:{p}/a b", "http://127.0.0.1:{p}/é", "http://127.0.0.1:{p}/a\tb",
            "http://127.0.0.1:{p}/a\r\nX: y", "http://127.0.0.1:{p}/a\x00b", "http://127.0.0.1:{p}/ "]
BAD_HEADERS = [{"A": "x\r\nB: 1"}, {"A": "x\ny"}, {"A": "x\x00y"}, {"A": "x\x7fy"}, {"A": "☃"}, {"A": 5},
               {"A B": "x"}, {"A\r\nB": "x"}, {"": "x"}, {"@f": "x"}, {5: "x"}]
BAD_METHODS = ["GET\r\nX: y", "GE T", "", "G\x00ET", "-X", 5, None, "GET\n"]


@pytest.mark.parametrize("url", BAD_URLS)
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_bad_url_is_refused_before_any_connection(listener, url, method):
    port, hits = listener
    with pytest.raises(DatevNotSent) as ei:
        make_urllib_transport()(method, url.format(p=port), {}, b"x" if method == "POST" else None)
    assert isinstance(ei.value, DatevError) and ei.value.status is None
    assert hits == []


@pytest.mark.parametrize("headers", BAD_HEADERS)
def test_a_bad_header_is_refused_before_any_connection(listener, headers):
    port, hits = listener
    with pytest.raises(DatevNotSent):
        make_urllib_transport()("GET", f"http://127.0.0.1:{port}/x", headers, None)
    assert hits == []


def test_a_nul_in_a_header_value_is_no_longer_sent(listener):
    # http.client does not reject NUL: before the fix this request reached the server
    port, hits = listener
    with pytest.raises(DatevNotSent):
        make_urllib_transport()("POST", f"http://127.0.0.1:{port}/x", {"X-A": "a\x00b"}, b"{}")
    assert hits == []


@pytest.mark.parametrize("method", BAD_METHODS)
def test_a_bad_method_is_refused_before_any_connection(listener, method):
    port, hits = listener
    with pytest.raises(DatevNotSent):
        make_urllib_transport()(method, f"http://127.0.0.1:{port}/x", {}, None)
    assert hits == []


def test_the_refusal_echoes_nothing_of_the_value():
    with pytest.raises(DatevNotSent) as ei:
        make_urllib_transport()("GET", "http://h/x", {"A": "SECRETVALUE\r\nB: 1"}, None)
    assert "SECRETVALUE" not in str(ei.value)
    with pytest.raises(DatevNotSent) as ei:
        make_urllib_transport()("GET", "http://h/SECRET path", {}, None)
    assert "SECRET" not in str(ei.value)


def test_a_never_sent_post_documents_is_a_plain_error_not_maybe_created(listener):
    port, hits = listener
    for base in (f"http://127.0.0.1:{port}/a b", f"http://127.0.0.1:{port}/é"):
        cl = DatevConnectClient(DatevConfig(base_url=base), make_urllib_transport())
        with pytest.raises(DatevNotSent) as ei:
            cl.create_document({"x": 1})
        assert not isinstance(ei.value, DatevMaybeCreated)
        with pytest.raises(DatevNotSent):
            cl.get_info()                       # was a raw UnicodeEncodeError for the non-ASCII base
    assert hits == []


def test_legal_requests_still_pass_the_checks(monkeypatch):
    seen = []

    class Resp:
        status = 200
        headers = {"X": "y"}

        _done = False

        def read(self, n=-1):          # (R22-2) _read_capped reads in chunks until EOF (b"")
            if self._done:
                return b""
            self._done = True
            return b"ok"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class Opener:
        def open(self, req, timeout=None):
            seen.append((req.get_method(), req.full_url, dict(req.header_items())))
            return Resp()
    monkeypatch.setattr(tr.urllib.request, "build_opener", lambda *a, **k: Opener())
    t = make_urllib_transport()
    # TAB and a latin-1 value are legal header values, a lower-case method is fine, HTTPS and mixed-case scheme too
    assert t("get", "HTTPS://h:1/x?q=1#f", {"X-Ok": "a\tb", "X-L": "café"}, None).status == 200
    assert len(seen) == 1 and seen[0][0].upper() == "GET"


# --- errors raised by http.client BEFORE it connects map to NotSent; later errors keep maybe-sent --------------------
def _with_opener(monkeypatch, make_error):
    calls = []

    class Opener:
        def open(self, req, timeout=None):
            calls.append(req.get_method())
            raise make_error()
    monkeypatch.setattr(tr.urllib.request, "build_opener", lambda *a, **k: Opener())
    return make_urllib_transport(), calls


@pytest.mark.parametrize("make_error", [lambda: http.client.InvalidURL("nonnumeric port: 'x'"),
                                        lambda: UnicodeEncodeError("ascii", "é", 0, 1, "ordinal not in range")])
@pytest.mark.parametrize("method", ["GET", "HEAD", "POST"])
def test_an_http_client_preflight_error_is_not_sent_and_not_retried(monkeypatch, make_error, method):
    t, calls = _with_opener(monkeypatch, make_error)
    with pytest.raises(DatevNotSent):
        t(method, "http://h:1/x", {}, b"x" if method == "POST" else None)
    assert calls == [method]


def test_a_failed_request_construction_is_not_sent(monkeypatch):
    def boom(*a, **k):
        raise ValueError("unknown url type: 'SECRETURL'")
    monkeypatch.setattr(tr.urllib.request, "Request", boom)
    with pytest.raises(DatevNotSent) as ei:
        make_urllib_transport()("GET", "http://h:1/x", {}, None)
    assert "SECRETURL" not in str(ei.value)
    assert ei.value.__cause__ is None and not ei.value.__context__


def test_an_error_after_the_request_left_stays_maybe_sent(monkeypatch):
    t, calls = _with_opener(monkeypatch, lambda: http.client.IncompleteRead(b"p", 10))
    cl = DatevConnectClient(DatevConfig(base_url="http://h:1/datev/api/dms/v2"), t)
    with pytest.raises(DatevMaybeCreated):
        cl.create_document({"a": 1})
    with pytest.raises(DatevError) as ei:
        t("GET", "http://h:1/x", {}, None)
    assert not isinstance(ei.value, DatevNotSent)
    assert calls == ["POST", "GET", "GET"]            # the GET was retried once, the POST sent once


# --- R17-3: a deterministic pre-flight refusal is not retried (curl) ----------------------------------------------
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_a_curl_preflight_refusal_of_a_read_is_not_retried(monkeypatch, method):
    slept = []
    monkeypatch.setattr(tr.time, "sleep", lambda s: slept.append(s))
    popen = []
    monkeypatch.setattr(tr.subprocess, "Popen", lambda *a, **k: popen.append(1))
    for url, headers in (("https://127.0.0.1:1/a b", {}), ("https://h/x", {"A": "x\r\nB: 1"})):
        with pytest.raises(DatevNotSent):
            make_curl_sso_transport(curl="curl")(method, url, headers, None)
    assert slept == [] and popen == []


def test_with_get_retry_does_not_retry_a_refusal_but_retries_a_transient_not_sent():
    sleeps, calls = [], []

    def refusing(method, url, headers, body=None):
        calls.append(1)
        raise tr._Refused("x")
    with pytest.raises(DatevNotSent):
        tr.with_get_retry(refusing, sleep=sleeps.append)("GET", "u", {}, None)
    assert calls == [1] and sleeps == []

    calls.clear()

    def refused_connect(method, url, headers, body=None):
        calls.append(1)
        raise DatevNotSent("curl rc 7")             # connection refused: transient, retried
    with pytest.raises(DatevNotSent):
        tr.with_get_retry(refused_connect, sleep=sleeps.append)("GET", "u", {}, None)
    assert calls == [1, 1] and sleeps == [2]
