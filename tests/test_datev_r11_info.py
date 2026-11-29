# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 11 info items: R11-3 (a falsy non-string ``base_url`` in the config file is an unusable value,
not 'unset'), R11-5 (``writeback`` with a non-dict provenance / baseline and ``is_loopback`` /
``self_signed_allowed`` with a non-string stay inside their verdict / bool contract)."""
import json

import pytest

from datev import config, transport
from datev.config import DEFAULT_BASE, is_loopback, self_signed_allowed
from datev.inapp import DatevService
from datev.types import DatevError, HttpResponse

from test_datev_inapp import _connected


@pytest.fixture
def connect_with(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "basis_dir", lambda: tmp_path)
    seen = []

    def factory(allow_self_signed=False, *a, **k):
        def tr(method, url, headers, body=None):
            seen.append(url)
            return HttpResponse(200, {}, b'{"feature":"DokAb"}')
        return tr
    monkeypatch.setattr(transport, "make_curl_sso_transport", factory)

    def go(cfg_obj):
        (tmp_path / "datev.config.json").write_text(json.dumps(cfg_obj), encoding="utf-8")
        seen.clear()
        return DatevService.connect({}, my_sid="S-1"), seen
    return go


@pytest.mark.parametrize("value", [False, 0, 0.0, [], {}, ""])
def test_a_falsy_non_null_base_url_in_the_file_fails_loudly(connect_with, value):      # R11-3
    with pytest.raises(DatevError):
        connect_with({"base_url": value})


@pytest.mark.parametrize("value", [True, 5, ["x"], {"a": 1}])
def test_a_truthy_non_string_base_url_in_the_file_fails_loudly(connect_with, value):
    with pytest.raises(DatevError):
        connect_with({"base_url": value})


def test_null_or_absent_base_url_means_not_configured(connect_with):
    for obj in ({"base_url": None}, {}, {"verify_tls": False}):
        svc, seen = connect_with(obj)
        assert svc.status()["base_url"].startswith(DEFAULT_BASE)
        assert seen and seen[0].startswith(DEFAULT_BASE)


def test_a_valid_base_url_still_wins(connect_with):
    svc, _ = connect_with({"base_url": "https://good:1/anything"})
    assert svc.status()["base_url"] == "https://good:1/datev/api/dms/v2"


@pytest.mark.parametrize("prov,baseline", [(None, None), ({}, None), (None, {}), ("x", {}), ({}, "x"),
                                           ([], []), (5, 5)])
def test_writeback_with_non_dict_inputs_is_an_error_verdict_and_writes_nothing(tmp_path, prov, baseline):  # R11-5
    client, good_prov, good_baseline = _connected()
    if prov == {}:
        prov = good_prov            # only the baseline is bad
    if baseline == {}:
        baseline = good_baseline    # only the provenance is bad
    res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=str(tmp_path))
    assert res["ok"] is False and res["verdict"] == "error" and res["error"]
    assert client.uploaded == [] and client.puts == []
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("value", [5, 5.5, ["https://localhost"], {"a": 1}, b"https://localhost", object(), True])
def test_loopback_and_self_signed_policy_never_raise_on_a_non_string(value):           # R11-5
    assert is_loopback(value) is False
    assert self_signed_allowed({}, value) is False
    assert self_signed_allowed({"verify_tls": False}, value) is True


def test_loopback_none_and_empty_stay_false():
    assert is_loopback(None) is False and is_loopback("") is False
