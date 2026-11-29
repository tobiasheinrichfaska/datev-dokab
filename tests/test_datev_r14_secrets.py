# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 14 (R14-1): the rejected-``base_url`` hint never shows ANY part of a secret userinfo, also when the
password contains '@' followed by '/', '?' or '#' (so the '@' lies INSIDE urlparse's netloc and the text between
the password's '@' and the '/' looked like a host). The property test checks every window of the secret, not just
sentinels at both ends."""
import random
import re

import pytest

from datev.config import validate_base_url
from datev.types import DatevError


def _everywhere(exc):
    seen, out, stack = set(), [], [exc]
    while stack:
        e = stack.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        out.append(f"{e!s}|{e!r}|{e.args!r}")
        stack += [e.__cause__, e.__context__]
    return "\n".join(out).casefold()


MIDDLE = [
    "https://user:abc@MIDDLESECRET/tail@host.example",
    "https://user:abc@MIDDLESECRET?q@host.example",
    "https://user:abc@MIDDLESECRET#q@host.example",
    "http://u:abc@MIDDLESECRET/x@host.example",
    "https://u:abc@MIDDLESECRET:99999/x@host.example",
    "https://u:abc@MIDDLESECRET:80/x@host.example",
    "http://u:abc@MIDDLESECRET?x@host.example:99999",
]


@pytest.mark.parametrize("url", MIDDLE)
def test_a_password_fragment_between_two_ats_is_never_shown(url):
    with pytest.raises(DatevError) as ei:
        validate_base_url(url)
    text = _everywhere(ei.value)
    assert "middlesecret" not in text and "abc" not in text
    assert "host.example" in text


def test_a_normal_credentialed_url_still_names_its_host():
    with pytest.raises(DatevError) as ei:
        validate_base_url("https://user:pw@host.example")
    assert "https://host.example" in str(ei.value)


def test_an_unusable_text_after_the_last_at_gives_a_fixed_placeholder():
    with pytest.raises(DatevError) as ei:
        validate_base_url("http://u:abc@SEC!RET/x@ho$t")
    text = _everywhere(ei.value)
    assert "sec" not in text and "ret" not in text and "ho$t" not in text
    assert "<zugangsdaten entfernt>" in text


_ALNUM = "QZKWJXV0123456"
_PUNCT = "/?#@:[]\\;%.-_"


def _secret(rnd):
    n = rnd.randint(4, 16)
    return "".join(rnd.choice(_ALNUM) if rnd.random() < .6 else rnd.choice(_PUNCT) for _ in range(n))


def _leaks(secret, text):
    for k in range(len(secret) - 3):
        w = secret[k:k + 4].casefold()
        if w in text:
            return w
    for run in re.findall(r"[A-Za-z0-9]{3,}", secret):
        if run.casefold() in text:
            return run
    return None


# the secret sits in the userinfo (password) at a random position among other userinfo text, or in path/query
_TEMPLATES = [
    "https://{ui}@h.example", "https://{ui}@h.example/p", "http://{ui}@h.example", "ftp://{ui}@h.example:99999",
    "https://{ui}@h.example:99999/x@y", "{ui}@h.example", "//{ui}@h.example", "https://{ui}@[::1",
    "https://{ui}@h.example?a=b", "https://{ui}@h.example#f", "https://h.example/{ui}", "https://h.example?{ui}",
    "https://u:{ui}@h.example/x@h2.example", "https://{ui}@h.example:80",
]


def test_property_no_window_of_a_secret_ever_appears():
    rnd = random.Random(1414)
    rejected = 0
    for _ in range(12000):
        secret = _secret(rnd)
        pos = rnd.randint(0, 4)
        ui = "u:" + "xy"[:pos % 3] + secret + "ab"[:pos % 2]       # random position inside the userinfo
        url = rnd.choice(_TEMPLATES).format(ui=ui)
        try:
            validate_base_url(url)
        except DatevError as e:
            rejected += 1
            text = _everywhere(e)
            hit = _leaks(secret, text)
            assert hit is None, (url, hit, text)
    assert rejected > 6000
