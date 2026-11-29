# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 15 (R15-F1): ``validate_base_url`` only rejected an ``@`` inside urlparse's netloc, so a password followed
by '/', '?' or '#' before the ``@`` (``https://hunter2#@dokab.example``) was ACCEPTED with the password as the
hostname (``https://hunter2``) and the real host silently dropped. Userinfo is forbidden anyway, and no hostname
contains an ``@``: any ``@`` in the raw value (also a lookalike that NFKC-normalises to one) is refused."""
import random

import pytest

from datev.config import dms_base_url, iam_base_url, master_data_base_url, validate_base_url
from datev.types import DatevError

# every character whose NFKC form contains an ASCII '@'
AT_LOOKALIKES = ["@", "＠", "﹫"]

SHAPES = [
    "https://hunter2{at}dokab.example",
    "https://hunter2#{at}dokab.example",
    "https://hunter2/{at}dokab.example",
    "https://hunter2?{at}dokab.example",
    "https://user:hunter2#{at}dokab.example:58452",
    "https://dokab.example/path#{at}x",
    "https://dokab.example/{at}",
    "https://dokab.example?{at}",
    "https://dokab.example#{at}",
    "https://dokab.example:58452/x/{at}y",
]


@pytest.mark.parametrize("at", AT_LOOKALIKES)
@pytest.mark.parametrize("shape", SHAPES)
def test_an_at_sign_anywhere_is_refused(shape, at):
    raw = shape.format(at=at)
    with pytest.raises(DatevError) as ei:
        validate_base_url(raw)
    assert "hunter2" not in f"{ei.value!s}|{ei.value!r}"


@pytest.mark.parametrize("raw", ["https://hunter2#@dokab.example", "https://hunter2/@dokab.example",
                                 "https://hunter2?@dokab.example"])
def test_the_derived_bases_never_take_the_password_as_host(raw):
    # dms_base_url is the lenient helper: it falls back to the default, never to host "hunter2"
    assert "hunter2" not in dms_base_url({"base_url": raw})
    with pytest.raises(DatevError):
        validate_base_url(raw)


def test_the_derived_bases_come_only_from_a_validated_value():
    ok = validate_base_url("https://dokab.example:58452/anything")
    assert ok == "https://dokab.example:58452"
    dms = dms_base_url({"base_url": ok})
    assert master_data_base_url(dms) == "https://dokab.example:58452/datev/api/master-data/v1"
    assert iam_base_url(dms) == "https://dokab.example:58452/datev/api/iam/v1"


ALPHABET = list("ab-_.:/?#@[]%\\;0129 \t＠／？＃：﹫℀İk") + ["K", "ä"]


def test_hostile_alphabet_accept_path_never_changes_the_host_and_has_no_userinfo():
    """Whatever the validator ACCEPTS must be ``https://<netloc>`` where the netloc is exactly the text the user
    typed right after ``https://`` up to the first '/', '?' or '#', and contains no userinfo / '@'."""
    from urllib.parse import urlparse
    rng = random.Random(15)
    accepted = 0
    for _ in range(60000):
        body = "".join(rng.choice(ALPHABET) for _ in range(rng.randint(1, 14)))
        raw = "https://" + body
        try:
            out = validate_base_url(raw)
        except DatevError:
            continue
        accepted += 1
        typed_host = raw[len("https://"):]
        for sep in "/?#":
            typed_host = typed_host.split(sep, 1)[0]
        assert out == "https://" + typed_host, (raw, out)
        assert "@" not in raw and "@" not in out
        p = urlparse(out)
        assert p.username is None and p.password is None and p.netloc == typed_host
    assert accepted > 300      # the property is not vacuous
