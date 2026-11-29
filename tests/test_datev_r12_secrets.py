# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 12, R12-1: a ``base_url`` error never echoes credentials (userinfo, or anything a hostile
``user:pw/x@host`` split leaves in the port); R12-I1: ``shown`` with an int subclass whose ``bit_length`` raises."""
import json
import logging

import pytest

from datev import config
from datev.config import validate_base_url
from datev.inapp import DatevService
from datev.types import DatevConfig, DatevError, shown

SECRET = "SuperSecret"
BASE = "https://h/datev/api/dms/v2"


# ===================================== R12-1: no credentials in errors ===============================
LEAKY = [
    f"https://admin:{SECRET}@host.example",
    f"http://user:{SECRET}@h",
    f"https://u:{SECRET}@h:99999",
    f"https://u:{SECRET}@h:abc",
    f"https://u:{SECRET}@[::1",
    f"https://u:{SECRET}@-bad.example",
    f"https://u:{SECRET}@h:0",
    f"https://u:Super/{SECRET}@host.example",       # '/' ends the netloc: 'u:Super' is a bad port
    f"https://u:Super?{SECRET}@host.example",
    f"https://u:Super#{SECRET}@host.example",
    f"ftp://u:{SECRET}@host.example",
    f"https://u:{SECRET}@host.example:",
]


def _everywhere(exc):
    chain, e = [], exc
    while e is not None:
        chain.append(f"{e!s}|{e!r}|{e.args!r}")
        e = e.__cause__ or e.__context__
    return "\n".join(chain)


@pytest.mark.parametrize("url", LEAKY)
def test_validate_base_url_never_echoes_credentials(url):
    with pytest.raises(DatevError) as ei:
        validate_base_url(url)
    text = _everywhere(ei.value)
    assert SECRET not in text and "Super" not in text.replace("SuperSecret", "")
    assert "admin" not in text and "@" not in text


def test_the_error_still_names_scheme_and_host():
    with pytest.raises(DatevError) as ei:
        validate_base_url(f"http://user:{SECRET}@host.example")
    assert "http://host.example" in str(ei.value)


@pytest.mark.parametrize("url", LEAKY)
def test_connect_with_a_settings_override_leaks_nothing(url, tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("DATEV_CONFIG_DIR", str(tmp_path))
    caplog.set_level(logging.DEBUG)
    with pytest.raises(DatevError) as ei:
        DatevService.connect(settings={"dms_base_url": url})
    assert SECRET not in _everywhere(ei.value) and SECRET not in caplog.text


@pytest.mark.parametrize("url", LEAKY)
def test_connect_with_a_config_file_value_leaks_nothing(url, tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("DATEV_CONFIG_DIR", str(tmp_path))
    (tmp_path / config.CONFIG_NAME).write_text(json.dumps({"base_url": url}), encoding="utf-8")
    caplog.set_level(logging.DEBUG)
    with pytest.raises(DatevError) as ei:
        DatevService.connect(settings={})
    assert SECRET not in _everywhere(ei.value) and SECRET not in caplog.text


def test_dms_base_url_fallback_does_not_leak(caplog):
    caplog.set_level(logging.DEBUG)
    assert config.dms_base_url({"base_url": f"https://u:{SECRET}@h"}) == config.DEFAULT_BASE + config.DMS_PATH
    assert SECRET not in caplog.text


def test_a_config_password_never_reaches_repr_of_the_config():
    cfg = DatevConfig(BASE, username="u", password=SECRET)
    assert SECRET not in repr(cfg) and SECRET not in str(cfg)


# ===================================== R12-I1 =========================================================
def test_shown_survives_an_int_subclass_whose_bit_length_raises():
    class Evil(int):
        def bit_length(self):
            raise RuntimeError("boom")

        def __str__(self):
            raise RuntimeError("boom")
    out = shown(Evil(10 ** 5000))
    assert out == repr("<Evil with %d bits>" % int.bit_length(10 ** 5000))


