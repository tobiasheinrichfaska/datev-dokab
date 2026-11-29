# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 8 (R8-2, R8-4): an element-level shape surprise (a non-string ``name``, a non-string
``feature``) never raises; a hostile ``checkout_user.name`` on somebody else's checkout is still
verdict ``locked`` and ``status()`` keeps working."""
import pytest

from datev.inapp import DatevService, _parse_folders, _text_of, checkout_label

from test_datev_inapp import FakeClient, _connected

HOSTILE = [5, 1.5, True, {"a": 1}, ["x"], None, b"x", object()]


def test_text_of_keeps_only_strings():
    assert _text_of("  a b ") == "a b"
    for bad in HOSTILE:
        assert _text_of(bad) == ""


@pytest.mark.parametrize("bad", HOSTILE)
def test_checkout_label_survives_a_hostile_user_name(bad):
    doc = {"checked_out": True, "checkout_user": {"name": bad}, "checkout_computer": "PC1 (u)"}
    assert checkout_label(doc) == "PC1 (u)"
    assert checkout_label({"checked_out": True, "checkout_user": {"name": bad}}) is None


@pytest.mark.parametrize("bad", HOSTILE)
def test_parse_folders_survives_hostile_names(bad):
    out = _parse_folders([{"id": 1, "name": bad, "registers": [{"id": 2, "name": bad}]}])
    assert out == [{"id": 1, "name": "", "registers": [{"id": 2, "name": ""}]}]


@pytest.mark.parametrize("bad", HOSTILE)
def test_list_clients_survives_hostile_names(bad):
    class C(FakeClient):
        def list_clients(self):
            return [{"id": "g1", "number": "1", "name": bad}, "x", ["y"], 7]
    assert DatevService(C()).list_clients() == [{"guid": "g1", "number": "1", "name": ""}]


@pytest.mark.parametrize("bad", HOSTILE)
def test_writeback_on_a_foreign_checkout_with_a_hostile_name_is_locked(bad, monkeypatch):
    monkeypatch.setenv("COMPUTERNAME", "MYBOX")
    monkeypatch.setenv("USERNAME", "anna")
    client, prov, baseline = _connected()
    client.document["checked_out"] = True
    client.document["checkout_computer"] = "OTHERBOX (maxima)"
    client.document["checkout_user"] = {"id": "u2", "name": bad}
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["verdict"] == "locked" and res["ok"] is False and client.puts == []
    assert res["checkout_by"] == "OTHERBOX (maxima)"          # the computer still names who


def test_writeback_locked_even_if_the_label_itself_fails(monkeypatch):
    import datev.inapp as inapp
    monkeypatch.setenv("USERNAME", "anna")
    client, prov, baseline = _connected()
    client.document.update(checked_out=True, checkout_computer="OTHERBOX (maxima)")

    def boom(doc):
        raise RuntimeError("label")
    monkeypatch.setattr(inapp, "checkout_label", boom)
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["verdict"] == "locked" and res["checkout_by"] is None and client.puts == []


@pytest.mark.parametrize("feature", [5, ["DMS"], {"a": 1}, 1.5, True, None])
def test_connect_keeps_a_non_string_feature_as_none_and_status_works(feature):
    class C(FakeClient):
        def get_info(self):
            return {"feature": feature}
    svc = DatevService.connect(client=C(), my_sid="S-1-5-21-1")
    assert svc.feature is None
    st = svc.status()
    assert st["connected"] is False and st["keeps_revisions"] is False


def test_status_does_not_raise_for_a_non_string_feature_set_directly():
    st = DatevService(FakeClient(), feature=5).status()
    assert st["connected"] is False and st["feature"] is None and st["keeps_revisions"] is False


def test_a_string_feature_is_kept():
    st = DatevService(FakeClient(), feature="DMS").status()
    assert st["connected"] is True and st["feature"] == "DMS" and st["keeps_revisions"] is True
