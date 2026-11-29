# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 7 (R7-2, R7-5, R7-6a): a hostile/odd shape never escapes as a raw TypeError, the urllib
transport's OSError is retried for GET/HEAD only, and a bad ``backup_dir`` is verdict ``backup_failed``."""
import os

import pytest

from datev.inapp import DatevService, pick_connection_user
from datev.transport import with_get_retry
from datev.types import HttpResponse

from test_datev_inapp import FakeClient, _connected

SURPRISES = [5, "abc", None, 1.5, True, {"a": 1}]


class Odd(FakeClient):
    def __init__(self, **kw):
        super().__init__()
        self.__dict__.update(kw)

    def list_domains(self):
        return self.domains

    def list_clients(self):
        return self.clients

    def list_users(self):
        return self.users


@pytest.mark.parametrize("shape", SURPRISES)
def test_list_placements_survives_every_shape(shape):
    assert isinstance(DatevService(Odd(domains=shape)).list_placements(), list)
    assert isinstance(DatevService(Odd(domains={"domains": shape})).list_placements(), list)
    assert DatevService(Odd(domains=[{"id": 1, "folders": shape}])).list_placements() == []
    got = DatevService(Odd(domains=[{"id": 1, "folders": [{"id": 3, "registers": shape}]}])
                       ).list_placements()
    assert got == [{"id": 3, "name": "", "registers": []}]


@pytest.mark.parametrize("shape", SURPRISES)
def test_list_clients_survives_every_shape(shape):
    assert DatevService(Odd(clients=shape)).list_clients() == []
    assert DatevService(Odd(clients={"clients": shape})).list_clients() == []


@pytest.mark.parametrize("shape", SURPRISES)
def test_pick_connection_user_survives_every_shape(shape):
    assert pick_connection_user(shape) is None
    assert pick_connection_user({"resources": shape}) is None


@pytest.mark.parametrize("shape", [5, "abc", {"resources": 7}])
def test_hostile_users_answer_on_a_checked_out_document_is_locked_not_an_exception(shape):
    client, prov, baseline = _connected()
    client.document["checked_out"] = True
    client.document["checkout_computer"] = "OTHERBOX (maxima)"
    client.users = shape
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["verdict"] == "locked" and client.puts == [] and client.uploaded == []


def test_a_failing_ownership_check_means_not_mine_so_locked(monkeypatch):
    client, prov, baseline = _connected()
    client.document["checked_out"] = True
    svc = DatevService(client)

    def boom(doc):
        raise TypeError("hostile")
    monkeypatch.setattr(svc, "_is_my_checkout", boom)
    res = svc.writeback(prov, baseline, b"x")
    assert res["verdict"] == "locked" and client.puts == [] and client.uploaded == []


# --- R7-5: the urllib transport raises OSError, which must be retried for GET/HEAD only ---
@pytest.mark.parametrize("method", ["GET", "HEAD", "get"])
def test_get_retry_retries_an_oserror_once(method):
    calls, sleeps = [], []

    def once(m, u, h, b=None):
        calls.append(m)
        if len(calls) == 1:
            raise ConnectionResetError("reset")
        return HttpResponse(200, {}, b"ok")
    res = with_get_retry(once, sleep=sleeps.append, delay=7)(method, "u", {})
    assert res.status == 200 and len(calls) == 2 and sleeps == [7]


def test_get_retry_gives_up_after_the_second_oserror():
    calls = []

    def once(m, u, h, b=None):
        calls.append(m)
        raise ConnectionResetError("reset")
    with pytest.raises(ConnectionResetError):
        with_get_retry(once, sleep=lambda d: None)("GET", "u", {})
    assert len(calls) == 2


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_a_write_is_never_replayed_after_an_oserror(method):
    calls = []

    def once(m, u, h, b=None):
        calls.append(m)
        raise ConnectionResetError("reset")
    with pytest.raises(ConnectionResetError):
        with_get_retry(once, sleep=lambda d: None)(method, "u", {}, b"x")
    assert len(calls) == 1


# --- R7-6a: a bad backup_dir is a verdict, not an exception ---
@pytest.mark.parametrize("bad", ["a\x00b", 5, b"bytes-dir", 1.5, ["x"]])
def test_a_bad_backup_dir_is_backup_failed_and_nothing_is_written(bad, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)           # R10-3: a relative/odd dir must not litter the repo root
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=bad)
    assert res["ok"] is False and res["verdict"] == "backup_failed" and res["error"]
    assert client.uploaded == [] and client.puts == []
    assert os.listdir(tmp_path) == []     # ... and the failed backup created no directory either
