# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 15 (R15-F2): ``build_curl_args`` appended the URL as a bare positional, so a ``base_url`` that starts with
'-' (``DatevConfig`` is public; the probe passes the GUI entry unvalidated) became a curl OPTION
(``-o/tmp/pwned/info``). The URL is now passed as ``--url <value>`` and a value that is not an ``https://`` URL is
refused before any argument is built. The other untrusted shapes ('@file' as a header: curl reads headers from the
file) are refused too."""
import pytest

from datev.client import DatevConnectClient
from datev.transport import build_curl_args
from datev.types import DatevConfig, DatevError, DatevNotSent, HttpResponse

EVIL_URLS = ["-o/tmp/pwned/info", "--config", "--config=/etc/passwd", "@/etc/passwd", "-K/tmp/x", "-Kx",
             "http://h/x", "ftp://h/x", "file:///etc/passwd", "HTTPS://h/x ", " https://h/x", "", "h/x",
             "--output /tmp/pwned", "-", None, 5]


@pytest.mark.parametrize("url", EVIL_URLS)
def test_a_url_that_is_not_https_is_refused_without_echo(url):
    with pytest.raises(DatevNotSent) as ei:
        build_curl_args("GET", url, {}, False, "/o", curl="curl")
    assert isinstance(ei.value, DatevError)
    text = f"{ei.value!s}|{ei.value!r}"
    if isinstance(url, str) and url.strip():
        assert url.strip() not in text


def test_the_url_follows_dash_dash_url_so_it_can_never_be_an_option():
    args = build_curl_args("GET", "https://h/v2/info", {}, False, "/o", curl="curl")
    assert args[-2:] == ["--url", "https://h/v2/info"]
    assert args.count("https://h/v2/info") == 1


def test_a_base_url_shaped_like_an_option_never_reaches_curl_as_one():
    seen = []

    def transport(m, u, h, b):
        seen.append(u)
        return HttpResponse(200, {}, b"{}")

    DatevConnectClient(DatevConfig(base_url="-o/tmp/pwned"), transport).get_info()
    assert seen == ["-o/tmp/pwned/info"]
    with pytest.raises(DatevNotSent):
        build_curl_args("GET", seen[0], {}, False, "/tmp/out", curl="curl")


@pytest.mark.parametrize("key", ["@/etc/passwd", "@x", "A\nB", "A:B", "A\x00B", "", "A B"])
def test_a_header_name_that_curl_would_read_from_a_file_or_split_is_refused(key):
    with pytest.raises(DatevNotSent) as ei:
        build_curl_args("GET", "https://h/x", {key: "v"}, False, "/o", curl="curl")
    assert "/etc/passwd" not in str(ei.value)


def test_normal_headers_and_the_body_file_are_unchanged():
    args = build_curl_args("POST", "https://h/x", {"Content-Type": "application/json", "X-A_b.c": "@v"}, False, "/o",
                           "/tmp/body", "/tmp/hdr", curl="curl")
    assert "Content-Type: application/json" in args and "X-A_b.c: @v" in args
    assert args[args.index("--data-binary") + 1] == "@/tmp/body"
