# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r2, R2-1: an empty datev.config.json is {} (logged); malformed/non-object stays a loud
DatevError when it is the only source; a settings dms_base_url override beats a bad file."""
import logging

import pytest

from datev import config, transport
from datev.inapp import DatevService
from datev.types import DatevError, HttpResponse


@pytest.fixture
def cfgdir(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "basis_dir", lambda: tmp_path)
    seen = []

    def fake_factory(allow_self_signed=False, *a, **k):
        def tr(method, url, headers, body=None):
            seen.append(url)
            return HttpResponse(200, {}, b'{"feature":"DokAb"}')
        return tr
    monkeypatch.setattr(transport, "make_curl_sso_transport", fake_factory)
    return tmp_path, seen


@pytest.mark.parametrize("content", [b"", b"   \r\n\t ", b"\xef\xbb\xbf  \n"])
def test_empty_or_whitespace_file_is_empty_config_with_warning(cfgdir, caplog, content):
    d, _ = cfgdir
    (d / "datev.config.json").write_bytes(content)
    with caplog.at_level(logging.WARNING):
        assert config.load_config() == {}
    assert any("datev.config.json" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("content", [b"{bad", b"null", b"[1]", b'"x"'])
def test_malformed_or_non_object_stays_loud(cfgdir, content):
    d, _ = cfgdir
    (d / "datev.config.json").write_bytes(content)
    with pytest.raises(DatevError, match="datev.config.json"):
        config.load_config()


def test_connect_with_bad_file_and_no_override_raises(cfgdir):
    d, _ = cfgdir
    (d / "datev.config.json").write_bytes(b"{bad")
    with pytest.raises(DatevError, match="datev.config.json"):
        DatevService.connect({}, my_sid="S-1")


def test_settings_override_wins_over_a_bad_file(cfgdir):
    d, seen = cfgdir
    (d / "datev.config.json").write_bytes(b"{bad")
    svc = DatevService.connect({"dms_base_url": "https://good:1"}, my_sid="S-1")
    assert svc is not None
    assert seen and seen[0].startswith("https://good:1/datev/api/dms/v2")


def test_empty_file_connects_with_default_host(cfgdir):
    d, seen = cfgdir
    (d / "datev.config.json").write_bytes(b"")
    DatevService.connect({}, my_sid="S-1")
    assert seen and seen[0].startswith(config.DEFAULT_BASE)
