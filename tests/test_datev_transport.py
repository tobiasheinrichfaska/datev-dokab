# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Transport hardening: curl args, temp-file cleanup, urllib https/redirect policy."""
import os

import pytest

from datev import transport
from datev.synthetic_pdf import make_test_pdf
from datev.transport import build_curl_args, make_curl_sso_transport, make_urllib_transport
from datev.types import DatevError


def _args(method="GET", **kw):
    return build_curl_args(method, "https://h/x", {}, False, "o", curl="curl", **kw)


def test_q_first_and_double_dash_before_url():
    a = _args()
    assert a[:2] == ["curl", "-q"]
    assert a[-2:] == ["--", "https://h/x"]


@pytest.mark.parametrize("m", ["GET", "HEAD", "get"])
def test_retry_for_reads(m):
    assert "--retry" in _args(m)


@pytest.mark.parametrize("m", ["POST", "PUT", "DELETE", "PATCH"])
def test_no_retry_for_writes(m):
    a = _args(m)
    assert not any(x.startswith("--retry") for x in a)


class _FakePopen:
    seen = []

    def __init__(self, args, stdin=None, stdout=None, stderr=None, creationflags=0):
        out = args[args.index("-o") + 1]
        _FakePopen.seen.append([out, args[args.index("-D") + 1]] +
                               ([args[args.index("--data-binary") + 1][1:]] if "--data-binary" in args else []))
        with open(out, "wb") as f:
            f.write(b"BODY")
        stdout.write(b"200")

    def wait(self, timeout=None):
        return 0


def test_temp_files_removed_after_success():
    _FakePopen.seen.clear()
    t = make_curl_sso_transport(popen=_FakePopen, curl="curl")
    r = t("POST", "https://h/x", {}, b"data")
    assert r.status == 200 and r.body == b"BODY"
    paths = _FakePopen.seen[0]
    assert len(paths) == 3 and all(not os.path.exists(p) for p in paths)
    assert not os.path.exists(os.path.dirname(paths[0]))


def test_temp_files_removed_after_failure():
    class Boom(_FakePopen):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            raise RuntimeError("spawn failed")

    _FakePopen.seen.clear()
    t = make_curl_sso_transport(popen=Boom, curl="curl")
    with pytest.raises(RuntimeError):
        t("PUT", "https://h/x", {}, b"data")
    assert all(not os.path.exists(p) for p in _FakePopen.seen[0])


def test_urllib_rejects_non_https():
    t = make_urllib_transport()
    for u in ("http://h/x", "file:///etc/passwd", "ftp://h/x"):
        with pytest.raises(DatevError):
            t("GET", u, {})


def test_urllib_refuses_redirects():
    h = transport._NoRedirect()
    assert h.redirect_request(None, None, 302, "Found", {}, "https://evil/x") is None


def test_synthetic_pdf_type_and_newlines():
    with pytest.raises(TypeError):
        make_test_pdf(b"bytes")
    pdf = make_test_pdf("a\r\nb\nc\rd")
    assert b"(a b c d)" in pdf
