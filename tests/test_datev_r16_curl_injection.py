# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 16 (R16-1): R15-F2 validated header NAMES only. A header VALUE or the METHOD containing CR/LF made
curl send extra headers / split the request line, and a NUL made ``Popen`` raise a raw ``ValueError``. Every argv
element built from a caller value (method, URL, header values, file paths, ``curl``) is now checked and refused as
``DatevNotSent``."""
import pytest

from datev.transport import build_curl_args
from datev.types import DatevError, DatevNotSent

BAD = ["\r\n", "\n", "\r", "\x00", "\x01", "\x7f", "\x1b"]


def _call(**kw):
    a = dict(method="GET", url="https://h/x", headers={}, allow_self_signed=False, out_path="/o", curl="curl")
    a.update(kw)
    return build_curl_args(a.pop("method"), a.pop("url"), a.pop("headers"), a.pop("allow_self_signed"),
                           a.pop("out_path"), **a)


@pytest.mark.parametrize("bad", BAD)
def test_a_header_value_with_a_control_character_is_refused_without_echo(bad):
    secret = "SECRETVALUE"
    with pytest.raises(DatevNotSent) as ei:
        _call(headers={"Accept": f"a{bad}X-Injected: {secret}"})
    assert isinstance(ei.value, DatevError)
    assert secret not in f"{ei.value!s}|{ei.value!r}"


@pytest.mark.parametrize("bad", BAD)
def test_a_method_with_a_control_character_is_refused(bad):
    with pytest.raises(DatevNotSent):
        _call(method=f"GET{bad}X-MethodInj: 1")


@pytest.mark.parametrize("method", ["", "G ET", "GET /x", "-X", "@f", "GE:T", None, 5, b"GET"])
def test_a_method_that_is_not_a_token_is_refused(method):
    with pytest.raises(DatevNotSent):
        _call(method=method)


@pytest.mark.parametrize("value", [None, 5, b"x", ["a"]])
def test_a_non_string_header_value_is_refused(value):
    with pytest.raises(DatevNotSent):
        _call(headers={"Accept": value})


@pytest.mark.parametrize("bad", ["\r\n", "\n", "\x00", " ", "\t", "\x7f"])
def test_a_url_with_whitespace_or_control_characters_is_refused(bad):
    with pytest.raises(DatevNotSent):
        _call(url=f"https://h/x{bad}y")


@pytest.mark.parametrize("field", ["out_path", "body_path", "header_path", "curl"])
@pytest.mark.parametrize("bad", ["\x00", "\n", "\r"])
def test_a_path_or_curl_name_with_nul_or_newline_is_refused(field, bad):
    kw = {"out_path": "/o"}
    kw[field] = f"/tmp/a{bad}b"
    out = kw.pop("out_path")
    with pytest.raises(DatevNotSent):
        build_curl_args("POST", "https://h/x", {}, False, out, **({"curl": "curl"} | kw))


def test_nul_never_reaches_popen_as_a_value_error():
    with pytest.raises(DatevNotSent):
        _call(headers={"Accept": "a\x00b"})


def test_legitimate_values_are_unchanged():
    args = _call(method="PUT", headers={"Content-Type": "application/json; charset=utf-8", "X-T": "a\tb"},
                 body_path="/tmp/b", header_path="/tmp/h")
    assert "Content-Type: application/json; charset=utf-8" in args and "X-T: a\tb" in args
    assert args[args.index("-X") + 1] == "PUT"

