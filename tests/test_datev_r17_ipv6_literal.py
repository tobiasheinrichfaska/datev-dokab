# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 17 (R17-2): a bracketed host must be a real IPv6 address. ``urlparse`` only checks ``v<hex>.<anything>`` for an
IPvFuture literal, so ``https://[vF.{a,b}]`` / ``[v1.-o]`` / ``[v1."x]`` used to pass the base-URL policy (and
``dms_base_url`` pinned the DMS path onto them), although the README promises valid hostname labels."""
import pytest

from datev.config import dms_base_url, validate_base_url
from datev.types import DatevError

BAD = ["https://[vF.{a,b}]:58452", "https://[v1.-o]", 'https://[v1."x]', "https://[V1.x]", "https://[v1.x]:1",
       "https://[vF.a]/p", "https://[v1.--url]", "https://[::1::]", "https://[1:2:3:4:5:6:7:8:9]", "https://[g::1]",
       "https://[]", "https://[x]:1/", "https://[::1", "https://[1.2.3.4]", "https://[::1]x"]
GOOD = ["https://[::1]", "https://[::1]:58452", "https://[1::]", "https://[1::]:443", "https://[::]", "https://[fe80::1]",
        "https://[2001:db8::1]:58452", "https://[::ffff:1.2.3.4]", "https://[1:2:3:4:5:6:7:8]"]


@pytest.mark.parametrize("raw", BAD)
def test_a_bracketed_host_that_is_not_an_ipv6_address_is_refused(raw):
    with pytest.raises(DatevError):
        validate_base_url(raw)


@pytest.mark.parametrize("raw", BAD)
def test_dms_base_url_falls_back_to_the_default_for_them(raw):
    default = "https://default.example/datev/api/dms/v2"
    assert dms_base_url({"base_url": raw}, default=default) == default


@pytest.mark.parametrize("raw", GOOD)
def test_real_ipv6_literals_stay_accepted(raw):
    assert validate_base_url(raw) == raw
    assert dms_base_url({"base_url": raw}).startswith(raw + "/datev/api/dms/v2")


def test_the_refusal_names_no_literal_text():
    with pytest.raises(DatevError) as ei:
        validate_base_url("https://[v1.SECRETLITERAL]")
    assert "SECRETLITERAL" not in str(ei.value)
