# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 17: one deterministic assertion per REAL survivor of the round-17 mutation run (200 fresh AST mutants with new
operators, 30 survived; each test below was shown to kill its mutation in a COPY of the tree, see the CHANGELOG).

Pinned: G1 an IPv6 literal ending in ``::`` is a valid base URL (a port check must not see the ``]``) · G2 ``_safe_host``
refuses a bad host that ends in a dot, so the credentials guard of the URL hint holds for it (R14-1) · G3 the ``sid`` of the
fallback user of ``pick_connection_user`` · G4 ``is_my_checkout`` of a non-dict · G5 the message of an error with an empty
body · G6 a 2xx error envelope with leading whitespace is an error · G7 ``parse_header_dump`` with whitespace-only blocks
and with a header block that starts after blank lines · G8 a whitespace-padded ``active`` string · G9 lower-case methods in
the curl transport.

Equivalent survivors, justified (not pinned): ``config`` ``Zp`` category (U+2029 ``isspace`` is already true) · ``config``
``[-1]`` -> ``[0]`` after the ``@`` split (no ``@`` can remain, refused earlier) · ``.lower()`` of a lower-case constant or of
``p.scheme`` (already lower-case) and in the credentials-free hint (message case only) · the BOM byte strings (``\\xff\\xfe`` ->
``\\xff``: every valid BOM still matches, any other 0xFE/0xFF start is invalid UTF-8 and a ``DatevError`` either way) ·
``inapp`` ``[^)]+`` -> ``[^)]*`` (``"()"`` gives the session user ``""``, the no-match value) · the diag-only duplicate of
``is_my_checkout`` and ``my_machine`` (``COMPUTERNAME`` key; the Windows environment is case-insensitive) · the ``what``
text (unused when a label is given) · the placeholder ``file_id`` of the pre-validation payload (discarded) · ``or {}`` ->
``or not {}`` of ``capture_provenance`` (the AttributeError is swallowed by the same ``except Exception: pass``) ·
``"-sS"`` -> ``"-Ss"`` (curl short flags commute) · ``.strip()`` of curl's stderr (message whitespace) · ``(0, None)`` ->
``(0,)`` (the return code is an int after ``wait()``)."""
import pytest

from datev import transport
from datev.client import DatevConnectClient, _error_from_body
from datev.config import _safe_host, _url_hint, validate_base_url
from datev.inapp import is_my_checkout, pick_connection_user
from datev.transport import make_curl_sso_transport, parse_header_dump
from datev.types import DatevConfig, DatevError, HttpResponse

from test_datev_r4 import FakeProc, _patch_popen

BASE = "https://h/datev/api/dms/v2"
GUID = "0a0a0a01-0000-4000-8000-000000000001"


# --- G1 -------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("raw", ["https://[1::]", "https://[::]", "https://[1::]:443", "https://[2001:db8::]:58452"])
def test_an_ipv6_literal_ending_in_a_colon_is_accepted(raw):
    assert validate_base_url(raw) == raw


def test_an_ipv6_literal_still_needs_a_valid_port_after_the_bracket():
    for raw in ("https://[1::]:", "https://[1::]:0", "https://[1::]:99999"):
        with pytest.raises(DatevError):
            validate_base_url(raw)


# --- G2 -------------------------------------------------------------------------------------------------------------
def test_safe_host_refuses_a_bad_name_that_ends_in_a_dot():
    assert _safe_host("a$b.") is None and _safe_host("a$b") is None
    assert _safe_host("host.example.") == "host.example." and _safe_host("a.") == "a."


def test_the_url_hint_never_echoes_a_password_shaped_host_with_a_trailing_dot():
    hint = _url_hint("https://u:p@Sup3r$ecret.")
    assert hint == "<Zugangsdaten entfernt>"
    assert "ecret" not in hint
    assert _url_hint("https://u:p@srv.corp.local.") == "https://srv.corp.local."


# --- G3 / G8 ---------------------------------------------------------------------------------------------------------
def test_the_fallback_user_carries_its_own_sid():
    users = [{"id": "u1", "display_name": "N", "linked_windows_identity": {"value": "S-1-5-21-1"}}]
    want = {"id": "u1", "name": "N", "sid": "S-1-5-21-1"}
    assert pick_connection_user(users, my_sid="S-1-5-OTHER") == want
    assert pick_connection_user(users) == want


@pytest.mark.parametrize("active", [" false", "False ", "no ", " 0", " FALSE ", "\tno\n", "", "  "])
def test_a_padded_inactive_string_is_inactive(active):
    assert pick_connection_user([{"id": "u1", "active": active}]) is None


@pytest.mark.parametrize("active", ["true", " true ", "yes", "1", True])
def test_a_padded_active_string_stays_active(active):
    assert pick_connection_user([{"id": "u1", "name": "n", "active": active}])["id"] == "u1"


# --- G4 -------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("doc", [None, [], "x", 5, ("checked_out",), [("checked_out", True)]])
def test_a_non_dict_document_is_not_my_checkout(doc):
    assert is_my_checkout(doc, my_machine="m", my_user="u", my_dms_id="i") is False


# --- G5 -------------------------------------------------------------------------------------------------------------
def test_an_error_with_no_text_gets_the_default_message():
    err = _error_from_body("", 500, "documents_create")
    assert str(err) == "DATEV documents_create fehlgeschlagen (500)" and err.status == 500 and err.body == ""
    assert str(_error_from_body("", 404, "x")) == "DATEV x fehlgeschlagen (404)"


def test_a_500_with_an_empty_body_through_the_client():
    cl = DatevConnectClient(DatevConfig(BASE), lambda *a, **k: HttpResponse(500, {}, b""))
    with pytest.raises(DatevError) as ei:
        cl.get_info()
    assert str(ei.value) == "DATEV info fehlgeschlagen (500)"


# --- G6 -------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("body", [b'\n{"error": "No License found K0001928"}', b'  {"error": "x"}',
                                  b'\xef\xbb\xbf {"error": "x"}', b'\r\n\t{"error_description": "x"}\r\n'])
@pytest.mark.parametrize("call", ["update", "delete"])
def test_a_2xx_error_envelope_with_leading_whitespace_is_an_error(call, body):
    cl = DatevConnectClient(DatevConfig(BASE), lambda *a, **k: HttpResponse(200, {}, body))
    with pytest.raises(DatevError):
        cl.update_structure_item(GUID, 5, 6) if call == "update" else cl.delete_document(GUID)


def test_an_empty_or_ok_body_with_whitespace_is_still_success():
    cl = DatevConnectClient(DatevConfig(BASE), lambda *a, **k: HttpResponse(200, {}, b'\n {"id": 1} \n'))
    assert cl.update_structure_item(GUID, 5, 6)["http_status"] == 200


# --- G7 -------------------------------------------------------------------------------------------------------------
def test_whitespace_only_blocks_are_ignored():
    assert parse_header_dump("A: b\n\n\n") == {"a": "b"}
    assert parse_header_dump("A: b\r\n\r\n  \r\n\r\n") == {"a": "b"}
    assert parse_header_dump("\n\n\n") == {}


def test_a_status_block_after_blank_lines_is_the_final_response():
    dump = "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Negotiate\n\n\nHTTP/1.1 200 OK\nLocation: https://h/x\n\n"
    assert parse_header_dump(dump) == {"location": "https://h/x"}
    assert parse_header_dump(dump.replace("\n", "\r\n")) == {"location": "https://h/x"}


# --- G9 -------------------------------------------------------------------------------------------------------------
@pytest.fixture
def _nosleep(monkeypatch):
    monkeypatch.setattr(transport.time, "sleep", lambda s: None)


@pytest.mark.parametrize("method", ["get", "Get", "head", "hEAD"])
def test_a_truncated_read_with_a_lower_case_method_is_an_error(monkeypatch, _nosleep, method):
    _patch_popen(monkeypatch, FakeProc(18, status=b"200 0.1 0", body=b"par"))
    with pytest.raises(DatevError):
        make_curl_sso_transport(curl="curl")(method, "https://h/x", {}, None)


@pytest.mark.parametrize("method", ["head", "Head", "HEAD"])
def test_a_head_has_an_empty_body_whatever_its_case(monkeypatch, _nosleep, method):
    _patch_popen(monkeypatch, FakeProc(0, status=b"200 0.1 0", body=b"HTTP/1.1 200 OK\r\n\r\n"))
    assert make_curl_sso_transport(curl="curl")(method, "https://h/x", {}, None).body == b""


def test_a_lower_case_post_returns_its_answer(monkeypatch, _nosleep):
    _patch_popen(monkeypatch, FakeProc(0, status=b"201 0.1 2", body=b"{}"))
    assert make_curl_sso_transport(curl="curl")("post", "https://h/x", {}, b"{}").body == b"{}"
