# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 7 (R7-1, R7-3, R7-4, R7-9): every caller-supplied create input is validated BEFORE the
upload (no orphan file), ``build_url`` rejects empty ids, ``parse_checkout_path`` only yields real
int64 ids and ``validate_base_url`` demands a real port when one is written."""
import pytest

from datev.config import validate_base_url
from datev.endpoints import ENDPOINTS, build_url
from datev.inapp import DatevService, build_create_payload
from datev.provenance import parse_checkout_path
from datev.types import DatevError

from test_datev_inapp import FakeClient

CG = "0c0c0c0c-0000-4000-8000-00000000000c"
UG = "0b0b0b0b-0000-4000-8000-000000000001"
GUID = "0a0a0a01-0000-4000-8000-0000000000aa"


def _svc():
    client = FakeClient()
    client.users = [{"id": UG, "active": True}]
    return client, DatevService(client)


# 0 is NOT in this list for folder/register: round 8 (R8-8) accepts it, see test_datev_r8_validation.py.
BAD_IDS = [-3, 2**63, 2**70, 1.9, True, False, "", " 5 ", "5\n", "١٢", "０５", "1e3", "-1",
           "9" * 20, [1], {"a": 1}]


@pytest.mark.parametrize("name,bad", [(n, b) for n in ("folder_id", "register_id") for b in BAD_IDS]
                         + [("domain_id", b) for b in [0, *BAD_IDS]])
def test_bad_placement_ids_raise_before_the_upload(name, bad):
    client, svc = _svc()
    with pytest.raises(DatevError):
        svc.file_document(b"%PDF", client_guid=CG, description="d", **{name: bad})
    assert client.uploaded == [] and client.creates == []


@pytest.mark.parametrize("kw", [
    {"client_guid": "zzz"}, {"client_guid": ""}, {"client_guid": None}, {"client_guid": 5},
    {"client_guid": CG + "\n"}, {"user_guid": "u1"}, {"user_guid": ""}, {"user_guid": 7},
    {"document_date": "not-a-date"}, {"document_date": "2025-13-01"}, {"document_date": "2025-02-30"},
    {"document_date": "20250114"}, {"document_date": "2025-W03-2"}, {"document_date": 20250114},
    {"document_date": "２０２５-01-14"},
    {"fiscal_year": "abc"}, {"fiscal_year": 0}, {"fiscal_year": 10000}, {"fiscal_year": True},
    {"fiscal_year": 2024.5}, {"fiscal_year": "２０２４"},
    {"fiscal_year": 2024, "fiscal_month": 0}, {"fiscal_year": 2024, "fiscal_month": 13},
    {"fiscal_year": 2024, "fiscal_month": "x"}, {"fiscal_year": 2024, "fiscal_month": False},
])
def test_bad_create_inputs_raise_before_the_upload(kw):
    client, svc = _svc()
    args = {"client_guid": CG, "description": "d"}
    args.update(kw)
    with pytest.raises(DatevError):
        svc.file_document(b"%PDF", **args)
    assert client.uploaded == [] and client.creates == []      # no orphan file, no create


def test_a_bad_server_user_id_is_refused_before_the_upload():
    client = FakeClient()
    client.users = [{"id": "not-a-guid", "active": True}]
    with pytest.raises(DatevError):
        DatevService(client).file_document(b"%PDF", client_guid=CG, description="d")
    assert client.uploaded == []


def test_valid_inputs_are_normalised_into_the_payload():
    p = build_create_payload(file_id=5, client_guid=CG, description="d", user_guid=UG,
                             domain_id="2", folder_id=177, register_id="461",
                             receipt_date="2025-03-14", fiscal_year="2025", fiscal_month=12)
    assert p["domain"] == {"id": 2} and p["folder"] == {"id": 177} and p["register"] == {"id": 461}
    assert p["receipt_date"] == "2025-03-14" and p["year"] == 2025 and p["month"] == 12
    q = build_create_payload(file_id=5, client_guid=CG, description="d", user_guid=UG,
                             receipt_date="", fiscal_year="", fiscal_month="")
    assert "receipt_date" not in q and "year" not in q and "month" not in q


@pytest.mark.parametrize("name", ["info", "domains", "documents", "documents_create"])
def test_urls_without_placeholders_are_unaffected(name):
    assert build_url("https://h:1/x", ENDPOINTS[name][1]).startswith("https://h:1/x/")


@pytest.mark.parametrize("bad", ["", "  ", None])
@pytest.mark.parametrize("tmpl,params", [
    ("/documents/{id}", {"id": None}),
    ("/documents/{id}/structure-items/{sid}", {"id": "a", "sid": None}),
])
def test_build_url_rejects_empty_ids(tmpl, params, bad):
    params = {k: (bad if v is None else v) for k, v in params.items()}
    with pytest.raises(ValueError):
        build_url("https://h:1/x", tmpl, params)


@pytest.mark.parametrize("tail", ["0", "9" * 5000, "9" * 19, "9" * 25, str(2**63), "００１２", "-5"])
def test_parse_checkout_path_rejects_unreal_file_ids(tail):
    assert parse_checkout_path(f"C:\\x\\{GUID}\\{tail}") == {}


def test_parse_checkout_path_still_accepts_real_ids():
    assert parse_checkout_path(f"C:\\x\\{GUID}\\9085416.pdf")["file_id"] == 9085416
    assert parse_checkout_path(f"C:\\x\\{GUID}\\{2**63 - 1}")["file_id"] == 2**63 - 1
    assert parse_checkout_path(f"C:\\x\\{GUID}\\1\\Rechnung")["file_id"] == 1


@pytest.mark.parametrize("raw", [
    "https://h:", "https://h:0", "https://h:65536", "https://h:99999", "https://[::1]:",
    "https://[::1]:0", "https://h.example:/datev", "https://h:0/datev/api",
])
def test_validate_base_url_rejects_an_empty_or_invalid_port(raw):
    with pytest.raises(DatevError):
        validate_base_url(raw)


@pytest.mark.parametrize("raw,out", [
    ("https://h", "https://h"), ("https://h:1", "https://h:1"), ("https://h:65535/x", "https://h:65535"),
    ("https://[::1]:58452/x", "https://[::1]:58452"), ("https://[::1]", "https://[::1]"),
])
def test_validate_base_url_accepts_real_ports(raw, out):
    assert validate_base_url(raw) == out
