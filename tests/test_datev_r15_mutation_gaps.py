# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 15, R15-3: one deterministic assertion per real survivor of the round-15 mutation run (150 AST mutants,
41 survived; each test below was shown to kill its mutation in a COPY of the tree, see the CHANGELOG).

Pinned: ``GET /info`` URL and method · the TLS-verification defaults (``make_urllib_transport``,
``make_curl_sso_transport``, ``DatevConfig``: self-signed is NOT tolerated unless asked for) · every name in
``__all__`` resolves · ``_safe_host`` bracket test · ``parse_header_dump`` status-line / colon-less lines · the
``Location`` fragment split · the hint texts / config log lines · the synthetic PDF's xref count, ``/Size`` and
offsets (structurally; pikepdf is used too when it is installed, the package itself stays dependency-free) ·
the diag breadcrumbs of the provenance capture / write-back / ownership check · ``whoami`` creationflags · the
``folder`` alternative key · the messages of the period / content / maybe-created errors.

Equivalent survivors, justified (not pinned as behaviour): ``config`` ``split`` -> ``rsplit`` and ``transport``
``split`` -> ``rsplit`` WITHOUT ``maxsplit`` (identical result) · ``config`` ``<32`` -> ``<33`` (a space is rejected by
the next check, only the message differs) · ``client`` ``"utf-8"`` -> ``"utf-"`` (codec alias, the same codec) ·
the ``what`` label of ``_ascii_id`` / ``build_create_payload`` when a ``label`` is given (never shown) · docstring
mutations (config, _log, types, client, inapp, synthetic_pdf, transport) · the ``endpoints`` message text that fails
loudly anyway."""
import inspect
import logging
import re
import subprocess
import sys

import pytest

import datev
from datev import config, inapp, transport
from datev.client import DatevConnectClient
from datev.config import _safe_host, validate_base_url
from datev.inapp import DatevService
from datev.synthetic_pdf import make_test_pdf
from datev.transport import make_curl_sso_transport, make_urllib_transport, parse_header_dump
from datev.types import DatevConfig, DatevError, HttpResponse

import test_datev_inapp as ti
from test_datev_inapp import FakeClient

GUID = "0a0a0a01-0000-4000-8000-000000000001"
BASE = "https://h/datev/api/dms/v2"


# --- M1 GET /info is the connect probe: method and URL pinned ----------------------------------------------------

def test_get_info_is_a_get_of_slash_info():
    calls = []

    def tr(method, url, headers, body=None):
        calls.append((method, url))
        return HttpResponse(200, {}, b'{"feature": "DokAB"}')
    assert DatevConnectClient(DatevConfig(BASE), tr).get_info() == {"feature": "DokAB"}
    assert calls == [("GET", BASE + "/info")]


# --- M2/M3 the TLS defaults: verification ON unless asked ---------------------------------------------------------

def test_the_self_signed_defaults_are_off_everywhere():
    assert DatevConfig(base_url="https://h").allow_self_signed is False
    for fn in (make_urllib_transport, make_curl_sso_transport):
        assert inspect.signature(fn).parameters["allow_self_signed"].default is False


def test_the_default_urllib_transport_verifies_certificates(monkeypatch):
    import ssl
    seen = []
    real = transport.urllib.request.HTTPSHandler

    class Spy(real):
        def __init__(self, *a, context=None, **k):
            seen.append(context)
            super().__init__(*a, context=context, **k)
    monkeypatch.setattr(transport.urllib.request, "HTTPSHandler", Spy)
    make_urllib_transport()
    make_urllib_transport(allow_self_signed=True)
    assert seen[0].verify_mode == ssl.CERT_REQUIRED and seen[0].check_hostname is True
    assert seen[1].verify_mode == ssl.CERT_NONE and seen[1].check_hostname is False


def test_the_default_curl_transport_does_not_pass_dash_k(monkeypatch):
    captured = []

    class P:
        returncode = 0

        def __init__(self, args, **k):
            captured.append(args)

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass
    monkeypatch.setattr(transport.subprocess, "Popen", P)
    try:
        make_curl_sso_transport(curl="curl")("GET", "https://h/x", {})
    except DatevError:
        pass                               # the fake curl wrote nothing: only the argument list matters
    assert captured and "-k" not in captured[0]


# --- M4 every public name resolves ----------------------------------------------------------------------------------

def test_every_name_in_all_resolves_and_star_import_works():
    for name in datev.__all__:
        assert getattr(datev, name) is not None, name
    ns = {}
    exec("from datev import *", ns)
    assert set(datev.__all__) <= set(ns)


# --- M5 _safe_host: a bracket pair, not one bracket -----------------------------------------------------------------

@pytest.mark.parametrize("cand", ["[::1", "::1]", "[", "]", "[]", "[zz]", "[::1]x"])
def test_safe_host_needs_both_brackets_and_hex_inside(cand):
    assert _safe_host(cand) is None


@pytest.mark.parametrize("cand", ["[::1]", "[fe80::1]", "a.example", "a_b.example", "a.example."])
def test_safe_host_accepts_real_hosts(cand):
    assert _safe_host(cand) == cand


def test_the_hint_keeps_an_underscore_host_after_the_userinfo():          # config "-_" -> "-"
    with pytest.raises(DatevError) as ei:
        validate_base_url("https://u:p@a_b.example")
    assert "a_b.example" in str(ei.value)


def test_the_hint_of_a_url_without_host_says_so():                          # config "<kein Host>" -> None
    with pytest.raises(DatevError) as ei:
        validate_base_url("https://:443")
    assert "<kein Host>" in str(ei.value)


# --- M6 parse_header_dump -------------------------------------------------------------------------------------------

def test_a_status_line_with_a_colon_is_not_a_header_and_a_colonless_line_is_skipped():
    out = parse_header_dump("HTTP/1.1 200 OK: all fine\r\nLocation: /x\r\ngarbage line\r\nX-A: b\r\n\r\n")
    assert out == {"location": "/x", "x-a": "b"}


# --- M7 Location: everything from the FIRST '#' on is dropped ---------------------------------------------------

def test_a_location_with_two_fragments_still_yields_the_id():
    def tr(method, url, headers, body=None):
        return HttpResponse(201, {"location": f"https://h/documents/{GUID}#a#b"}, b"")
    got = DatevConnectClient(DatevConfig(BASE), tr).create_document({"x": 1})
    assert got["id"] == GUID


# --- M8 config log lines ---------------------------------------------------------------------------------------------

def _logs(caplog):
    return [r.getMessage() for r in caplog.records if r.name == "datev"]


def test_an_empty_config_is_logged(tmp_path, caplog):
    p = tmp_path / "datev.config.json"
    p.write_text("  \n")
    with caplog.at_level(logging.DEBUG, logger="datev"):
        assert config.load_config(p) == {}
    assert any("is empty" in m and str(p) in m for m in _logs(caplog))


def test_an_unreadable_config_is_logged(tmp_path, caplog):
    p = tmp_path / "datev.config.json"
    p.mkdir()                                  # reading a directory is an OSError (not FileNotFoundError)
    with caplog.at_level(logging.DEBUG, logger="datev"), pytest.raises(DatevError):
        config.load_config(p)
    assert any("unusable" in m and str(p) in m for m in _logs(caplog))


def test_a_dangling_symlink_is_logged(tmp_path, caplog):
    p = tmp_path / "datev.config.json"
    try:
        p.symlink_to(tmp_path / "missing.json")
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks")
    with caplog.at_level(logging.DEBUG, logger="datev"), pytest.raises(DatevError):
        config.load_config(p)
    assert any("dangling symlink" in m for m in _logs(caplog))


# --- M8 synthetic PDF: xref count, /Size and offsets ------------------------------------------------------------------

def test_the_synthetic_pdf_xref_is_consistent():
    pdf = make_test_pdf()
    nobj = len(re.findall(rb"\n\d+ 0 obj\n", pdf))
    assert nobj == 5
    m = re.search(rb"xref\n0 (\d+)\n(.*?)trailer\n<< /Size (\d+) /Root 1 0 R >>\nstartxref\n(\d+)\n%%EOF$", pdf, re.S)
    assert m, "xref / trailer not in the expected shape"
    count, table, size, startxref = int(m.group(1)), m.group(2), int(m.group(3)), int(m.group(4))
    entries = table.split(b"\n")[:-1]
    assert count == size == nobj + 1 == len(entries)
    assert all(len(e) == 19 for e in entries)                     # 20-byte entries incl. the newline
    assert pdf[startxref:startxref + 4] == b"xref"
    for i, e in enumerate(entries[1:], start=1):
        off = int(e[:10])
        assert pdf[off:off + len(b"%d 0 obj" % i)] == b"%d 0 obj" % i


def test_the_synthetic_pdf_opens_strictly_when_pikepdf_is_available():
    pikepdf = pytest.importorskip("pikepdf")
    import io
    with pikepdf.open(io.BytesIO(make_test_pdf()), attempt_recovery=False) as pdf:   # a wrong xref raises
        assert len(pdf.pages) == 1


# --- M8 inapp: diag breadcrumbs, whoami flags, alt folder key, messages ------------------------------------------

def _capture_diag(monkeypatch):
    crumbs = []
    monkeypatch.setattr(inapp, "diag", crumbs.append)
    return crumbs


def test_the_provenance_capture_breadcrumb_names_both_ids(monkeypatch):
    crumbs = _capture_diag(monkeypatch)
    client = FakeClient(document={"change_date_time": "t0", "checked_out": False},
                        structure_items=[{"id": "77", "document_file_id": 555}])
    DatevService(client).capture_provenance(rf"C:\T\{GUID}\123.pdf", b"%PDF")
    assert ("[datev] resolved: file_id=555 (path=123) structure_item_id='77'" in crumbs), crumbs


def test_the_writeback_breadcrumb_names_the_verdict(monkeypatch):
    crumbs = _capture_diag(monkeypatch)
    monkeypatch.setenv("COMPUTERNAME", "MYBOX")
    monkeypatch.setenv("USERNAME", "anna")
    client, prov, baseline = ti._connected()
    client.document["checked_out"] = True
    client.document["checkout_computer"] = "OTHERBOX (maxima)"
    client.document["checkout_user"] = {"id": "u2", "name": "Maxima Muster"}
    assert DatevService(client).writeback(prov, baseline, b"x")["verdict"] == "locked"
    line = [c for c in crumbs if c.startswith("[datev] writeback:")]
    assert line == ["[datev] writeback: checked_out=True by_other=True "
                    "checkout_computer='OTHERBOX (maxima)' → verdict=locked"]


def test_the_ownership_breadcrumb_reports_both_user_comparisons(monkeypatch):
    crumbs = _capture_diag(monkeypatch)
    svc = DatevService(FakeClient(users=[]), my_sid=None)
    doc = {"checked_out": True, "checkout_computer": "WTS (USER1)",
           "checkout_user": {"id": " ABC ", "name": "N", "is_deleted": True}}
    monkeypatch.setenv("COMPUTERNAME", "TSHOST")
    monkeypatch.setenv("USERNAME", "user1")
    svc._is_my_checkout(doc)
    line = [c for c in crumbs if c.startswith("[datev] checkout ownership:")]
    assert len(line) == 1
    assert "session_user='USER1'" in line[0] and "same_session_user=True" in line[0]
    assert "same_dms_user=False" in line[0]                    # no connection user id known here
    assert "user={name='N' id=' ABC ' is_deleted=True}" in line[0]


def test_the_ownership_breadcrumb_dms_id_comparison_is_trimmed_and_case_insensitive(monkeypatch):
    crumbs = _capture_diag(monkeypatch)
    users = [{"id": "ABC", "active": True, "linked_windows_identity": {"value": "S-mine"}}]
    svc = DatevService(FakeClient(users=users), my_sid="S-mine")
    monkeypatch.setenv("COMPUTERNAME", "TSHOST")
    monkeypatch.setenv("USERNAME", "someoneelse")
    doc = {"checked_out": True, "checkout_computer": "WTS (other)", "checkout_user": {"id": " abc "}}
    assert svc._is_my_checkout(doc) is True
    assert "same_dms_user=True" in [c for c in crumbs if "checkout ownership" in c][0]


def test_whoami_is_called_with_the_no_window_flag_default(monkeypatch):
    seen = {}

    def run(args, **kw):
        seen.update(kw, args=args)

        class R:
            stdout = '"D\\u","S-1-5-21-1"'
        return R()
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.delattr(subprocess, "CREATE_NO_WINDOW", raising=False)
    assert inapp._current_user_sid() == "S-1-5-21-1"
    assert seen["creationflags"] == 0


def test_the_singular_folder_key_of_a_domain_is_read():
    folders = [{"id": 3, "name": "Eingang", "registers": []}]
    one = FakeClient()
    one.list_domains = lambda: [{"id": 1, "folder": folders}]
    single = DatevService(one).list_placements(1)
    assert [f["id"] for f in single] == [3]
    two = FakeClient()
    two.list_domains = lambda: [{"id": 9, "folder": folders}]      # id mismatch: the first-domain fallback
    assert [f["id"] for f in DatevService(two).list_placements(1)] == [3]


def test_error_messages_name_the_field():
    svc = DatevService(FakeClient(users=[]))
    with pytest.raises(DatevError, match="Dateiinhalt"):
        svc.file_document(b"", client_guid=GUID, description="d", user_guid=GUID)
    with pytest.raises(DatevError, match=r"Veranlagungsjahr: '0'"):
        inapp._checked_period(0, None)
    with pytest.raises(DatevError, match=r"Veranlagungsmonat: '13'"):
        inapp._checked_period(2024, 13)
    with pytest.raises(DatevError, match="^Veranlagungsmonat ohne Veranlagungsjahr$"):
        inapp._checked_period(None, 3)


def test_the_maybe_created_result_tells_the_user_to_check_datev():
    from datev.types import DatevMaybeCreated
    client = FakeClient(users=[{"id": GUID, "active": True}])

    def boom(payload):
        raise DatevMaybeCreated("x", 503)
    client.create_document = boom
    res = DatevService(client).file_document(b"%PDF", client_guid=GUID, description="Rechnung 7", user_guid=GUID)
    assert res["maybe_created"] is True and "möglicherweise angelegt" in res["error"]
    assert "in DATEV prüfen" in res["error"] and "(Beleg: Rechnung 7)" in res["error"]


def test_a_failing_get_info_during_connect_is_logged(caplog):
    class C(FakeClient):
        def get_info(self):
            raise DatevError("boom")
    with caplog.at_level(logging.DEBUG, logger="datev"):
        svc = DatevService.connect(client=C(), my_sid="S-1")
    assert svc.status()["feature"] is None
    assert any("get_info failed during connect" in m for m in _logs(caplog))
