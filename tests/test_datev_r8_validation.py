# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 8 (R8-1, R8-5, R8-8, R8-6c): the remaining create inputs (description, structure_name,
file_id, pdf_bytes) are validated before any network call, a month without a year is an error, and
folder/register id 0 is accepted (no evidence either way; only the certainly invalid is rejected)."""
import pytest

from datev.client import _ascii_id
from datev.inapp import DatevService, build_create_payload
from datev.types import DatevError

from test_datev_inapp import FakeClient

CG = "0c0c0c0c-0000-4000-8000-00000000000c"
UG = "0b0b0b0b-0000-4000-8000-000000000001"


def _svc():
    client = FakeClient()
    client.users = [{"id": UG, "active": True}]
    return client, DatevService(client)


def _payload(**kw):
    base = dict(file_id=5, client_guid=CG, description="d", user_guid=UG)
    base.update(kw)
    return build_create_payload(**base)


@pytest.mark.parametrize("bad", [None, "", "   ", "\n", 5, b"x", object(), ["d"], {1}])
@pytest.mark.parametrize("name", ["description", "structure_name"])
def test_blank_or_non_str_text_fields_raise_before_the_upload(name, bad):
    client, svc = _svc()
    with pytest.raises(DatevError):
        svc.file_document(b"%PDF", client_guid=CG, **{"description": "d", name: bad})
    assert client.uploaded == [] and client.creates == []


@pytest.mark.parametrize("bad", [b"", bytearray(), memoryview(b""), None, "%PDF", 5, [1]])
def test_empty_or_non_bytes_pdf_raises_before_any_call(bad):
    client, svc = _svc()
    with pytest.raises(DatevError):
        svc.file_document(bad, client_guid=CG, description="d")
    assert client.uploaded == [] and client.creates == []


@pytest.mark.parametrize("good", [b"%PDF", bytearray(b"%PDF"), memoryview(b"%PDF")])
def test_bytes_like_pdf_is_accepted(good):
    client, svc = _svc()
    assert svc.file_document(good, client_guid=CG, description="d")["ok"] is True
    assert len(client.uploaded) == 1


@pytest.mark.parametrize("bad", [0, -1, 2**70, True, 1.5, None, "x", "", "１２"])
def test_build_create_payload_validates_the_file_id(bad):
    with pytest.raises(DatevError):
        _payload(file_id=bad)


def test_build_create_payload_accepts_numeric_string_file_id():
    assert _payload(file_id="42")["structure_items"][0]["document_file_id"] == 42


def test_created_must_be_a_checked_date_when_given():
    with pytest.raises(DatevError):
        _payload(created="yesterday")
    assert _payload(created="2026-01-01T00:00:00")["structure_items"][0]["creation_date"] == "2026-01-01T00:00:00"


def test_month_without_year_raises_before_the_upload():
    client, svc = _svc()
    with pytest.raises(DatevError, match="Veranlagungsmonat"):
        svc.file_document(b"%PDF", client_guid=CG, description="d", fiscal_month=5)
    assert client.uploaded == []
    with pytest.raises(DatevError):
        _payload(fiscal_year="", fiscal_month="5")
    assert "month" not in _payload(fiscal_year=2024)           # year alone stays valid


@pytest.mark.parametrize("name", ["folder_id", "register_id"])
def test_zero_is_accepted_for_placements_only_the_certainly_invalid_is_rejected(name):
    # Evidence level: NONE either way (no spec, no live answer; docs show 177 / 461 only).
    key = name[:-3]
    assert _payload(**{name: 0})[key] == {"id": 0}
    assert _payload(**{name: "0"})[key] == {"id": 0}
    for bad in (-1, True, False, 1.0, 2**63, "0 ", "٠", "00000000000000000000"):
        with pytest.raises(DatevError):
            _payload(**{name: bad})


def test_zero_stays_invalid_for_domain_and_server_ids():
    with pytest.raises(DatevError):
        _payload(domain_id=0)
    with pytest.raises(DatevError):
        _ascii_id(0, "document_file_id")
    assert _ascii_id(0, "x", minimum=0) == 0
    with pytest.raises(DatevError):
        _ascii_id(-1, "x", minimum=0)


def test_ascii_id_message_for_caller_input_is_german_and_not_server_wording():
    with pytest.raises(DatevError) as e:
        _payload(folder_id=-1)
    msg = str(e.value)
    assert "Ordner-ID" in msg and "DATEV-Server" not in msg and "folder_id" not in msg
    with pytest.raises(DatevError) as e:
        _payload(register_id=-1)
    assert "Register-ID" in str(e.value)
    with pytest.raises(DatevError) as e:
        _payload(domain_id=-1)
    assert "Domänen-ID" in str(e.value)
    with pytest.raises(DatevError) as e:
        _ascii_id("x", "document_file_id")                     # a server-returned id keeps the server wording
    assert "vom DATEV-Server" in str(e.value)
