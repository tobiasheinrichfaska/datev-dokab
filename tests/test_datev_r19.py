"""Round 19 fixes."""
import logging

import pytest

from datev.inapp import DatevService, pick_connection_user

import test_datev_inapp as ti
from test_datev_inapp import _connected


def test_a_status_survives_bad_config_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("DATEV_CONFIG_DIR", str(tmp_path / "missing"))
    res = DatevService(object(), base_url="https://h/x").status()
    assert res["ok"] is True and res["config_path"] is None
    assert res["config_present"] is False and res["config_error"]


def test_b_sid_prefers_active_not_deleted():
    users = [{"id": "dead", "active": False, "linked_windows_identity": {"value": "S-1"}},
             {"id": "del", "is_deleted": True, "linked_windows_identity": {"value": "S-1"}},
             {"id": "live", "linked_windows_identity": {"value": "S-1"}}]
    assert pick_connection_user(users, "S-1")["id"] == "live"
    only_dead = users[:2]
    assert pick_connection_user(only_dead, "S-1")["id"] == "dead"


@pytest.mark.parametrize("flag", [None, "absent"])
@pytest.mark.parametrize("field", ["checkout_user", "checkout_computer"])
def test_c_lock_fails_closed_without_flag(flag, field, monkeypatch):
    monkeypatch.setenv("USERNAME", "someone-else")
    client, prov, baseline = _connected()
    doc = dict(client.document)
    doc.pop("checked_out", None)
    if flag is None:
        doc["checked_out"] = None
    doc[field] = {"name": "Bob", "id": "x"} if field == "checkout_user" else "WTS (BOB)"
    client.document = doc
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["ok"] is False and res["verdict"] == "locked"
    assert client.uploaded == [] and client.puts == []


@pytest.mark.parametrize("bad", ["text", 5, ["a"], object()])
def test_d_edited_bytes_type(bad):
    client, prov, baseline = _connected()
    client.calls = []
    res = DatevService(client).writeback(prov, baseline, bad)
    assert res["ok"] is False and res["verdict"] == "error" and res["error"]
    assert client.uploaded == [] and client.puts == []


def test_e_null_handler():
    assert any(isinstance(h, logging.NullHandler) for h in logging.getLogger("datev").handlers)


def test_f_max_time_monotonic():
    from datev.transport import _curl_max_time
    ts = [x / 4 for x in range(4, 600)]
    vals = [_curl_max_time(t) for t in ts]
    assert all(b >= a for a, b in zip(vals, vals[1:]))
    assert all(0 < v < t for v, t in zip(vals, ts))


@pytest.mark.parametrize("mt", [1e-9, 0.0001, 1e20, 0.5, 30])
def test_f_max_time_no_exponent(mt):
    from datev.transport import build_curl_args
    a = build_curl_args("GET", "https://h/x", {}, False, "/tmp/o", curl="curl", max_time=mt)
    v = a[a.index("--max-time") + 1]
    assert "e" not in v.lower() and float(v) > 0
