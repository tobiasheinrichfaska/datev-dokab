# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 6 (R6-5 .. R6-8b): Location survives chunked trailers, HEAD works through ``-I`` with
an empty body, the temp-file tracking window after mkstemp is closed, ``-w`` parsing accepts only
ASCII digits."""
import glob
import os

import pytest

from datev import transport
from datev.transport import build_curl_args, make_curl_sso_transport, parse_header_dump, parse_write_out

from test_datev_r4 import FakeProc

LOC = "https://h/v2/documents/0a0a0a01-0000-4000-8000-000000000001"


# --- R6-5: trailers ------------------------------------------------------------------------------
def test_trailer_block_does_not_replace_the_response_headers():
    dump = (f"HTTP/1.1 201 Created\r\nLocation: {LOC}\r\nTransfer-Encoding: chunked\r\n"
            "Trailer: X-T\r\n\r\nX-T: 1\r\n\r\n")
    h = parse_header_dump(dump)
    assert h["location"] == LOC and h["x-t"] == "1"


def test_final_response_wins_over_an_earlier_401_and_100_continue():
    dump = ("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nLocation: https://old/\r\n\r\n"
            "HTTP/1.1 100 Continue\r\n\r\n"
            f"HTTP/1.1 201 Created\r\nLocation: {LOC}\r\n\r\n")
    h = parse_header_dump(dump)
    assert h == {"location": LOC}


def test_header_dump_without_a_status_line_uses_the_last_block_and_empty_is_empty():
    assert parse_header_dump("A: 1\n\nB: 2\n") == {"b": "2"}
    assert parse_header_dump("") == {}


def test_transport_returns_location_for_a_chunked_answer_with_trailers(monkeypatch):
    dump = f"HTTP/1.1 201 Created\r\nLocation: {LOC}\r\n\r\nX-T: 1\r\n\r\n"

    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        with open(args[args.index("-D") + 1], "w") as f:
            f.write(dump)
        proc = FakeProc(0, status=b"201 0.1 2", body=b"")
        proc.attach(args, stdout, stderr)
        return proc
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    res = make_curl_sso_transport(curl="curl")("POST", "https://h/x", {}, b"{}")
    assert res.status == 201 and res.headers["location"] == LOC


# --- R6-6: HEAD ----------------------------------------------------------------------------------
def test_head_uses_dash_I_not_dash_X():
    args = build_curl_args("HEAD", "https://h/x", {}, False, "o", curl="curl")
    assert "-I" in args and "-X" not in args
    get = build_curl_args("GET", "https://h/x", {}, False, "o", curl="curl")
    assert "-X" in get and get[get.index("-X") + 1] == "GET" and "-I" not in get


def test_head_response_body_is_always_empty(monkeypatch):
    seen = []

    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        seen.append(args)
        proc = FakeProc(0, status=b"200 0.1 0", body=b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
        proc.attach(args, stdout, stderr)
        return proc
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    res = make_curl_sso_transport(curl="curl")("HEAD", "https://h/x", {}, None)
    assert res.status == 200 and res.body == b"" and "-I" in seen[0]


# --- R6-7: temp tracking window --------------------------------------------------------------------
@pytest.mark.parametrize("nth", [1, 3, 5])
def test_interrupt_right_after_mkstemp_leaves_no_temp_file(tmp_path, monkeypatch, nth):
    monkeypatch.setattr(transport.tempfile, "tempdir", str(tmp_path))
    real, n = os.close, [0]

    def bad(fd):
        n[0] += 1
        real(fd)
        if n[0] == nth:
            raise KeyboardInterrupt           # lands after mkstemp, before the path is "registered"
    monkeypatch.setattr(transport.os, "close", bad)
    with pytest.raises(KeyboardInterrupt):
        make_curl_sso_transport(curl="curl")("POST", "https://h/x", {}, b"{}")
    assert glob.glob(str(tmp_path / "datevprobe_*")) == []


# --- R6-8b: ASCII digits only ------------------------------------------------------------------------
@pytest.mark.parametrize("text", ["²³⁴ 0 0", "２００ 0 0", "٢٠٠ 0 0", "²00 0 0"])
def test_parse_write_out_rejects_non_ascii_digits(text):
    assert parse_write_out(text)[0] == 0


def test_parse_write_out_still_accepts_ascii_status():
    assert parse_write_out("204 0.1 0")[0] == 204
