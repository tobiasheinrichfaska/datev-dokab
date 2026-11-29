# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 8 (R8-7): one deterministic assertion per mutation that survived the round-8 run
(mutation numbers from the audit in brackets). Equivalent mutants (#9, #15, #69, #94) get no test."""
import re
import subprocess
from datetime import date, datetime

import pytest

from datev import inapp
from datev.client import DatevConnectClient, _error_from_body
from datev.config import IAM_PATH, iam_base_url, validate_base_url
from datev.inapp import DatevService, _checked_date, _checked_period, _now_iso
from datev.synthetic_pdf import make_test_pdf
from datev.types import (DatevAuthError, DatevConfig, DatevError, DatevLicenseError, HttpResponse)

from test_datev_inapp import FakeClient, _connected

BASE = "https://h:1/datev/api/dms/v2"


def _client(responder):
    seen = []

    def transport(method, url, headers, body=None):
        seen.append((method, url))
        return responder(method, url)
    return DatevConnectClient(DatevConfig(base_url=BASE), transport), seen


# [11] a datetime is not a calendar date
def test_checked_date_accepts_date_but_not_datetime():
    assert _checked_date(date(2026, 1, 2)) == "2026-01-02"
    with pytest.raises(DatevError):
        _checked_date(datetime(2026, 1, 2, 3, 4, 5))


# [12] the year/month digit string is at most 4 characters
def test_checked_period_digit_strings_are_at_most_four_characters():
    assert _checked_period("0012", "") == (12, None)
    with pytest.raises(DatevError):
        _checked_period(2024, "00012")
    with pytest.raises(DatevError):
        _checked_period("12345", None)


# [27] the fallback takes the first DICT domain, not a stray first element
def test_list_placements_fallback_skips_a_non_dict_first_domain():
    class C(FakeClient):
        def list_domains(self):
            return [5, {"id": 1, "folders": [{"id": 2, "name": "F"}]}]
    assert DatevService(C()).list_placements(domain_id=9) == [{"id": 2, "name": "F", "registers": []}]


# [51] an upload answer without an id names the missing id
@pytest.mark.parametrize("body", [b"{}", b'{"id": null}'])
def test_upload_without_an_id_is_a_kein_document_file_id_error(body):
    client, _ = _client(lambda m, u: HttpResponse(200, {}, body))
    with pytest.raises(DatevError, match="Kein document_file_id") as e:
        client.upload_document_file(b"%PDF")
    assert e.value.status == 200


# [54] get_document_raw returns the Location header
def test_get_document_raw_returns_the_location_header():
    client, _ = _client(lambda m, u: HttpResponse(200, {"location": "/x"}, b"{}"))
    res = client.get_document_raw("d1")
    assert res["location"] == "/x" and res["http_status"] == 200 and res["raw_body"] == "{}"


# [58] error_description wins over error; error alone is used
def test_error_from_body_prefers_the_description():
    assert str(_error_from_body('{"error": "a", "error_description": "b"}', 400, "n")) == "b"
    assert str(_error_from_body('{"error": "a"}', 400, "n")) == "a"


# [78] hostname labels may only hold letters, digits, - and _
@pytest.mark.parametrize("url", ["https://a!b", "https://a$b:1", "https://a b", "https://a,b", "https://a/b.c d"])
def test_validate_base_url_rejects_odd_hostname_characters(url):
    with pytest.raises(DatevError):
        validate_base_url(url)
    assert validate_base_url("https://a-b_c.example:1") == "https://a-b_c.example:1"


# [82] the IAM base keeps the IAM path and list_users calls it
def test_iam_base_url_and_list_users_use_the_iam_path():
    assert iam_base_url("https://h:1/datev/api/dms/v2") == "https://h:1" + IAM_PATH
    client, seen = _client(lambda m, u: HttpResponse(200, {}, b"[]"))
    client.list_users()
    assert seen == [("GET", "https://h:1" + IAM_PATH + "/users")]


# [83] all error classes are DatevErrors
def test_error_hierarchy():
    assert issubclass(DatevAuthError, DatevError) and issubclass(DatevLicenseError, DatevError)


# [86] [87] the synthetic PDF's xref is well formed
def test_synthetic_pdf_xref_is_consistent():
    data = make_test_pdf()
    assert data.count(b"0000000000 65535 f \n") == 1 and b"65535 n" not in data
    pos = int(re.search(rb"startxref\n(\d+)\n", data).group(1))
    assert data[pos:].startswith(b"xref\n")
    entries = re.findall(rb"(\d{10}) 00000 n \n", data)
    assert len(entries) == 5
    for number, off in enumerate(entries, start=1):
        assert data[int(off):].startswith(b"%d 0 obj\n" % number)


# [95] DATEV wants seconds, no microseconds
def test_now_iso_has_no_fraction():
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", _now_iso())


# [97] backup_dir="" means "no backup" (not a failure, no file)
def test_writeback_with_an_empty_backup_dir_writes_without_a_backup(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir="")
    assert res["ok"] is True and res["backup_path"] is None and len(client.puts) == 1
    assert list(tmp_path.iterdir()) == []


# [98] maybe_written carries the exception text as detail
def test_maybe_written_detail_is_the_exception_text():
    client, prov, baseline = _connected()

    def boom(doc_id, sid, file_id, revision_comment=None):
        raise DatevError("kaputt 503", 503, "")
    client.update_structure_item = boom
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["verdict"] == "maybe_written" and res["detail"] == "kaputt 503"


# [99] [100] an ok write-back returns the next baseline timestamp and the PUT status
def test_ok_writeback_returns_new_change_dt_and_http_status():
    client, prov, baseline = _connected()
    client.document["change_date_time"] = "2026-06-27T10:00:00"

    def put(doc_id, sid, file_id, revision_comment=None):
        client.document["change_date_time"] = "2026-06-27T11:11:11"   # the PUT moves the timestamp
        return {"http_status": 200, "raw_body": ""}
    client.update_structure_item = put
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["ok"] is True
    assert res["new_change_dt"] == "2026-06-27T11:11:11" and res["http_status"] == 200


# [102] connected means "/info named a feature", an empty string included
def test_status_connected_depends_on_the_feature_being_known():
    assert DatevService(FakeClient(), feature="").status()["connected"] is True
    assert DatevService(FakeClient(), feature=None).status()["connected"] is False


# [104] connect() asks for the Windows SID only when none was given
def test_connect_looks_up_the_sid_only_when_missing(monkeypatch):
    calls = []
    monkeypatch.setattr(inapp, "_current_user_sid", lambda: calls.append(1) or "S-1-5-21-9")
    assert DatevService.connect(client=FakeClient(), my_sid=None)._my_sid == "S-1-5-21-9"
    assert calls == [1]
    assert DatevService.connect(client=FakeClient(), my_sid="S-1-5-21-1")._my_sid == "S-1-5-21-1"
    assert calls == [1]


# [105] only an "S-1-" value is a SID
@pytest.mark.parametrize("stdout,expected", [('"d\\u","S-1-5-21-1"', "S-1-5-21-1"), ("u,S-1-5-21-1", "S-1-5-21-1"),
                                             ("u,X-1-5", None), ("u,S-2-5-21-1", None), ("", None)])
def test_current_user_sid_parses_the_csv(monkeypatch, stdout, expected):
    class R:
        pass
    r = R()
    r.stdout = stdout
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: r)
    assert inapp._current_user_sid() == expected
