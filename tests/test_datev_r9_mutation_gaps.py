# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 9 (R9-5): one deterministic assertion per surviving mutant of the round-9 mutation run."""
import os
import tempfile

import pytest

from datev import inapp
from datev.client import DatevConnectClient
from datev.inapp import (DatevService, _structure_items_list, _write_backup_atomic, is_my_checkout,
                         pick_connection_user, sha256)
from datev.provenance import match_entries
from datev.types import DatevConfig, DatevError, HttpResponse, program_keeps_revisions
from test_datev_inapp import FakeClient, _connected

CFG = DatevConfig("https://h/datev/api/dms/v2")


def _client_with(rows):
    import json
    return DatevConnectClient(CFG, lambda m, u, h, b=None: HttpResponse(
        200, {}, json.dumps({"clients": rows}).encode()))


def test_resolve_client_skips_a_row_without_id():                                   # [13]
    with pytest.raises(DatevError):
        _client_with([{"id": "", "number": 5}, {"id": None, "number": 5}]).resolve_client_guid(5)
    assert _client_with([{"id": "", "number": 5}, {"id": "0c0c0c0c-0000-4000-8000-0000000000a1", "number": 5}]
                        ).resolve_client_guid(5)["guid"] == "0c0c0c0c-0000-4000-8000-0000000000a1"


@pytest.mark.parametrize("attr,call,tail", [("_md_base", "list_clients", "/clients"),   # [23]
                                            ("_iam_base", "list_users", "/users")])    # [24]
def test_injected_base_with_trailing_slash_gives_no_double_slash(attr, call, tail):
    urls = []

    def tr(m, u, h, b=None):
        urls.append(u)
        return HttpResponse(200, {}, b"[]")
    c = DatevConnectClient(CFG, tr)
    setattr(c, attr, "https://h/base/")
    getattr(c, call)()
    assert urls == ["https://h/base" + tail]


def test_sha256_of_none_is_the_empty_digest():                                       # [26]
    assert sha256(None) == sha256(b"")


def test_active_no_string_is_inactive():                                             # [28]
    assert pick_connection_user([{"id": "a", "active": "no"}, {"id": "b", "active": "yes"}])["id"] == "b"
    assert pick_connection_user([{"id": "a", "active": "no"}]) is None


def test_dms_id_compare_strips_whitespace():                                         # [32]
    doc = {"checked_out": True, "checkout_computer": "WTS (OTHER)", "checkout_user": {"id": " AB-1 "}}
    assert is_my_checkout(doc, my_machine="m", my_user="me", my_dms_id="ab-1")
    doc["checkout_user"] = {"id": "ab-1"}
    assert is_my_checkout(doc, my_machine="m", my_user="me", my_dms_id=" AB-1 ")


def test_writeback_result_carries_the_structure_item_id(tmp_path):                  # [41]
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=str(tmp_path))
    assert res["ok"] and res["structure_item_id"] == 9085409


def test_list_clients_sorts_by_number_then_name():                                   # [42]
    svc = DatevService(FakeClientClients([{"id": "g1", "number": 5, "name": "B"},
                                          {"id": "g2", "number": 5, "name": "A"}]))
    assert [r["name"] for r in svc.list_clients()] == ["A", "B"]


def test_list_clients_accepts_guid_as_fallback_key():                                # [43]
    rows = DatevService(FakeClientClients([{"guid": "g9", "number": 1, "name": "N"}])).list_clients()
    assert rows == [{"guid": "g9", "number": "1", "name": "N"}]


class FakeClientClients(FakeClient):
    def __init__(self, rows):
        super().__init__()
        self._rows = rows

    def list_clients(self):
        return self._rows


def test_file_document_provenance_carries_the_structure_name():                     # [49]
    client = FakeClient(new_file_id=5555, created_id="created-guid",
                        structure_items=[{"id": 777, "document_file_id": 5555}])
    client.users = [{"id": "0b0b0b0b-0000-4000-8000-000000000002", "active": True}]
    res = DatevService(client).file_document(
        b"%PDF", client_guid="0c0c0c0c-0000-4000-8000-00000000000c", description="D",
        structure_name="Beleg-7.pdf")
    assert res["provenance"]["source_name"] == "Beleg-7.pdf"


def test_structure_items_without_id_are_dropped():                                   # [52]
    assert _structure_items_list([{"name": "x"}, {"id": 1}, {"id": 0}]) == [{"id": 1}, {"id": 0}]
    assert _structure_items_list({"structure_items": [{"name": "x"}]}) == []


def test_capture_provenance_source_name_is_the_basename():                           # [53]
    prov, _ = DatevService(FakeClient()).capture_provenance(
        "/tmp/x/0a0a0a02-0000-4000-8000-0000000000aa/9085416/Rechnung.pdf", b"x")
    assert prov["source_name"] == "Rechnung.pdf"


def test_backup_temp_file_is_created_next_to_the_target(monkeypatch, tmp_path):     # [65]
    seen = []
    real = tempfile.mkstemp

    def spy(*a, **k):
        seen.append(k.get("dir"))
        return real(*a, **k)
    monkeypatch.setattr(inapp.tempfile, "mkstemp", spy)
    target = tmp_path / "b.pdf"
    _write_backup_atomic(str(target), b"x")
    assert seen == [os.path.dirname(os.path.abspath(str(target)))] and target.read_bytes() == b"x"


def test_program_keeps_revisions_strips_whitespace():                                # [102]
    assert program_keeps_revisions(" DMS ") and program_keeps_revisions("\tDokAbRev\n")
    assert not program_keeps_revisions(" DokAb ")


def test_match_entries_treats_missing_desc_as_empty():                               # [109]
    entries = [{"desc": None, "name": "a", "size": 1}]
    assert match_entries(entries, title="") == entries
    assert match_entries(entries, title="x") == []


def test_writeback_with_a_file_id_that_no_longer_matches_the_item_writes_nothing(tmp_path):
    # [35] superseded by r18 I1: a provenance file_id that is not the structure item's file is refused
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(dict(prov, file_id=None), baseline, b"%PDF e",
                                         backup_dir=str(tmp_path))
    assert res["verdict"] == "file_changed" and client.puts == [] and client.uploaded == []


@pytest.mark.parametrize("url", ["https://h/p;a=1", "https://h/p?q;r"])
def test_semicolon_anywhere_in_the_base_url_is_refused(url):                       # [89]
    from datev.config import validate_base_url
    with pytest.raises(DatevError):
        validate_base_url(url)
