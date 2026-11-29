# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 8 (R8-3): the urllib transport maps ``http.client.HTTPException`` (BadStatusLine,
IncompleteRead, ...) and ``ssl.SSLError`` to ``DatevError``, so ``with_get_retry`` retries GET/HEAD once
and a POST /documents becomes ``DatevMaybeCreated`` instead of leaking a raw exception."""
import functools
import http.client
import ssl

import pytest

from datev import transport
from datev.client import DatevConnectClient
from datev.types import DatevConfig, DatevError, DatevMaybeCreated

ERRORS = [lambda: http.client.BadStatusLine("garbage"),
          lambda: http.client.IncompleteRead(b"par", 10),
          lambda: http.client.RemoteDisconnected("closed"),
          lambda: ssl.SSLError("handshake")]


def _transport(monkeypatch, make_error, calls):
    class Opener:
        def open(self, req, timeout=None):
            calls.append(req.get_method())
            raise make_error()
    monkeypatch.setattr(transport.urllib.request, "build_opener", lambda *a, **k: Opener())
    monkeypatch.setattr(transport, "with_get_retry",
                        functools.partial(transport.with_get_retry, sleep=lambda d: None))
    return transport.make_urllib_transport()


@pytest.mark.parametrize("make_error", ERRORS)
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_get_and_head_are_retried_once_and_then_a_datev_error(monkeypatch, make_error, method):
    calls = []
    t = _transport(monkeypatch, make_error, calls)
    with pytest.raises(DatevError) as e:
        t(method, "https://h:1/x", {}, None)
    assert calls == [method, method]
    assert type(make_error()).__name__ in str(e.value)


@pytest.mark.parametrize("make_error", ERRORS[:2] + ERRORS[3:])
def test_a_post_is_sent_once_and_the_create_becomes_maybe_created(monkeypatch, make_error):
    calls = []
    t = _transport(monkeypatch, make_error, calls)
    client = DatevConnectClient(DatevConfig(base_url="https://h:1/datev/api/dms/v2"), t)
    with pytest.raises(DatevMaybeCreated):
        client.create_document({"a": 1})
    assert calls == ["POST"]


def test_a_transient_http_exception_followed_by_success_is_retried(monkeypatch):
    calls = []

    class Resp:
        status = 200
        headers = {"X-A": "b"}

        _done = False

        def read(self, n=-1):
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
            calls.append(1)
            if len(calls) == 1:
                raise http.client.IncompleteRead(b"", 5)
            return Resp()
    monkeypatch.setattr(transport.urllib.request, "build_opener", lambda *a, **k: Opener())
    monkeypatch.setattr(transport, "with_get_retry",
                        functools.partial(transport.with_get_retry, sleep=lambda d: None))
    res = transport.make_urllib_transport()("GET", "https://h:1/x", {}, None)
    assert res.status == 200 and res.body == b"ok" and len(calls) == 2
