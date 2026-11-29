# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 14 (R14-2): urlparse's ValueError for a netloc that is invalid under NFKC normalisation (e.g. a '℀')
carries the WHOLE netloc incl. ``user:password@``. The URL helpers that parse a base URL must not let it escape."""
import pytest

from datev.client import DatevConnectClient
from datev.config import iam_base_url, master_data_base_url, self_signed_allowed
from datev.types import DatevConfig, DatevError

BAD = "https://user:SECRETPW℀@h.example/datev/api/dms/v2"


def _check(exc):
    seen, text, stack = set(), "", [exc]
    while stack:
        e = stack.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        text += f"{e!s}|{e!r}|{e.args!r}\n"
        stack += [e.__cause__, e.__context__]
    assert "secretpw" not in text.casefold() and "user" not in text.casefold()
    assert not isinstance(exc, ValueError)
    assert exc.__cause__ is None and exc.__context__ is None


@pytest.mark.parametrize("call", [
    lambda: self_signed_allowed({}, BAD),
    lambda: master_data_base_url(BAD),
    lambda: iam_base_url(BAD),
    lambda: DatevConnectClient(DatevConfig(BAD), lambda *a, **k: None),
], ids=["self_signed_allowed", "master_data_base_url", "iam_base_url", "client_init"])
def test_urlparse_valueerror_never_escapes_with_the_userinfo(call):
    with pytest.raises(DatevError) as ei:
        call()
    _check(ei.value)


def test_a_normal_url_is_unaffected():
    assert master_data_base_url("https://h.example/datev/api/dms/v2").startswith("https://h.example")
    assert iam_base_url("https://h.example/datev/api/dms/v2").startswith("https://h.example")
    assert self_signed_allowed({"verify_tls": True}, "https://h.example") is False
