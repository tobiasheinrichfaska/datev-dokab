# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 13 (R13-I1..I3): the rejected-``base_url`` hint is secret-safe for odd userinfo (a password with
'/', '?', '#', '@'), the curl stderr in an error is bounded, and a config-parse error carries no chain
back to the decoder (whose ``doc``/``object`` hold the whole config text incl. the password)."""
import json
import random

import pytest

import test_datev_r4 as r4
from datev import config, transport
from datev.config import validate_base_url
from datev.transport import make_curl_sso_transport
from datev.types import DatevError

SECRET = "SuperSecret"


def _everywhere(exc):
    seen, out, stack = set(), [], [exc]
    while stack:
        e = stack.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        out.append(f"{e!s}|{e!r}|{e.args!r}")
        stack += [e.__cause__, e.__context__]
    return "\n".join(out)


# (``https://sup3r/SuperSecret@host`` is a VALID url - host "sup3r" + a path - and is accepted, not rejected.)
ODD = [
    f"https://user:sup3r/{SECRET}@host.example",
    f"https://user:sup3r?{SECRET}@host.example",
    f"https://user:sup3r#{SECRET}@host.example",
    f"https://sup3r@{SECRET}@host.example",
    f"sup3r:{SECRET}@host.example",
    f"http://sup3r/{SECRET}@host.example",              # rejected for the scheme: the hint must not show "Super"
    f"http://sup3r?{SECRET}@host.example",
    f"http://sup3r#{SECRET}@host.example",
    f"ftp://sup3r?{SECRET}@host.example:99999",
]


@pytest.mark.parametrize("url", ODD)
def test_an_odd_userinfo_never_reaches_the_hint(url):
    with pytest.raises(DatevError) as ei:
        validate_base_url(url)
    text = _everywhere(ei.value)
    assert "sup3r" not in text and SECRET not in text and "@" not in text


def test_the_hint_names_the_host_after_the_last_at_only_when_urlparse_saw_the_userinfo():
    with pytest.raises(DatevError) as ei:
        validate_base_url(f"https://u:Super@host.example/{SECRET}")      # '@' inside the netloc: the host is named
    assert "host.example" in str(ei.value)
    # R15-F1: an '@' after '/', '?' or '#' cannot be told from a password / query text: placeholder, no host
    with pytest.raises(DatevError) as ei:
        validate_base_url(f"https://u:Super/{SECRET}@host.example")
    assert "host.example" not in str(ei.value) and "<Zugangsdaten entfernt>" in str(ei.value)


def test_property_a_secret_over_a_hostile_alphabet_never_appears():
    rnd = random.Random(1313)           # the secret is always the userinfo (password); a path/query is not shown
    alphabet = "/?#@:[]\\;%.-_ \t\x00‮​ab9"
    for _ in range(4000):
        secret = "qz9kx" + "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 12))) + "vw7lp"
        shape = rnd.choice(["https://u:{s}@h.example", "https://{s}@h.example", "http://u:{s}@h:99999",
                            "https://{s}@h.example/p", "{s}@h.example", "https://u:{s}@[::1",
                            "http://{s}@h.example", "http://u:{s}@h.example/x", "ftp://u:{s}@h.example"])
        url = shape.format(s=secret)
        try:
            validate_base_url(url)
        except DatevError as e:
            text = _everywhere(e)
            assert "qz9kx" not in text and "vw7lp" not in text, url
            if "@" in url:
                assert "@" not in text, url


# ---- curl stderr is bounded --------------------------------------------------------------------
def test_curl_stderr_in_the_error_is_capped(monkeypatch):
    r4._patch_popen(monkeypatch, r4.FakeProc(6, err=b"curl: (6) " + b"x" * 100000))
    with pytest.raises(DatevError) as ei:
        make_curl_sso_transport(curl="curl")("GET", "https://h/x", {})
    msg = str(ei.value)
    assert len(msg) < 600 and msg.endswith("…") and msg.startswith("SSO/curl fehlgeschlagen: curl: (6) ")


def test_a_short_curl_stderr_is_kept_whole(monkeypatch):
    r4._patch_popen(monkeypatch, r4.FakeProc(6, err=b"curl: (6) Could not resolve host"))
    with pytest.raises(DatevError) as ei:
        make_curl_sso_transport(curl="curl")("GET", "https://h/x", {})
    assert str(ei.value) == "SSO/curl fehlgeschlagen: curl: (6) Could not resolve host"
    assert transport._CURL_ERR_MAX == 500


# ---- a broken config leaves no decoder chain ----------------------------------------------------
@pytest.mark.parametrize("raw", [
    b'{"password": "' + SECRET.encode() + b'", broken',
    b'\xff\xfe{"password": "' + SECRET.encode() + b'"',
    b"[" * 100000 + SECRET.encode(),
], ids=["broken-json", "bad-bytes", "deep-nesting"])  # short ids: a 100k-char id overflows PYTEST_CURRENT_TEST on Windows
def test_a_broken_config_has_no_cause_or_context(tmp_path, raw):
    f = tmp_path / "datev.config.json"
    f.write_bytes(raw)
    with pytest.raises(DatevError) as ei:
        config.load_config(f)
    e = ei.value
    assert e.__cause__ is None and e.__context__ is None
    assert SECRET not in _everywhere(e)
    assert f.name in str(e)


def test_an_unreadable_config_keeps_its_oserror_cause(tmp_path):
    d = tmp_path / "datev.config.json"
    d.mkdir()
    with pytest.raises(DatevError) as ei:
        config.load_config(d)
    assert isinstance(ei.value.__cause__, OSError)
