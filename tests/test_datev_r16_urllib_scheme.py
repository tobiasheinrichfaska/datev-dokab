# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 16 (info I-3): ``urllib``'s default opener also handles ``file://`` (reads a local file), ``ftp://`` and
``data:``. The probe-only urllib transport now refuses every scheme except http/https as ``DatevNotSent`` (before
any I/O and without a retry); http itself stays allowed because the probe talks to loopback test servers."""
import pytest

from datev.transport import make_urllib_transport
from datev.types import DatevError, DatevNotSent


@pytest.mark.parametrize("url", ["file:///etc/hostname", "FILE:///etc/hostname", "ftp://h/x", "data:text/plain,hi",
                                 "gopher://h/x", "/etc/hostname", "", "  file:///etc/hostname", None, 5])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_non_http_scheme_is_refused_without_any_io(url, method):
    t = make_urllib_transport()
    with pytest.raises(DatevNotSent) as ei:
        t(method, url, {}, b"x" if method == "POST" else None)
    assert isinstance(ei.value, DatevError)
    assert "hostname" not in str(ei.value)


def test_a_file_url_never_returns_local_file_content(tmp_path):
    f = tmp_path / "secret.txt"
    f.write_text("TOPSECRET")
    with pytest.raises(DatevNotSent):
        make_urllib_transport()("GET", f.as_uri(), {}, None)


def test_a_refused_get_is_not_retried(monkeypatch):
    import datev.transport as tr
    slept = []
    monkeypatch.setattr(tr.time, "sleep", lambda s: slept.append(s))
    with pytest.raises(DatevNotSent):
        make_urllib_transport()("GET", "file:///x", {}, None)
    assert slept == []
