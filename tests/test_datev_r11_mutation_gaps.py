# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 11 (R11-2): one deterministic assertion per real survivor of the round-11 mutation run
(225 fresh mutants over all modules, 57 survived; the bracketed numbers are the mutant indices of that
run). The first block pins the nine POLICY / SAFETY decisions (a weaker implementation would send ``-k``
to the wrong host, disable TLS verification on a falsy value, forward an Authorization header, ...).

Survivors deliberately NOT pinned as a behaviour (equivalent, justified one by one; a few are still
killed as a side effect of a test below, which is noted there):
[27] the ``HTTP/`` guard in ``parse_header_dump``: a status line that contains ':' only adds a bogus key
(same reasoning as r10 [44]/[45]) · [46] a ``bytearray`` body is outside the ``HttpResponse.body: bytes``
contract (pinned anyway) · [64] ``if not file_id`` vs ``is None``: both raise DatevError (0/""/False are
rejected by ``_ascii_id``; only the message differs, pinned anyway) · [93] ``.strip("[]")``:
``urlparse().hostname`` already strips the brackets · [96] ``raw.strip()``: a whitespace-only value is
rejected by the isspace check with the same exception type · [97] DEL is category Cc and rejected by the
next check · [99] every Zs character is also ``isspace()`` · [100] every ``isspace()`` character is
Cc/Zs/Zl/Zp · [111] a non-str truthy base: ``validate_base_url`` raises, ``dms_base_url`` falls back to the
default either way · [137] the redundant ``is_connected`` guard (doc_guid / file_id None are rejected by the
next two checks) · [156] ``abspath``: ``mkstemp(dir="")`` ends up in the CWD and the ``os.replace`` target is
identical · [157] the temp-file prefix is cosmetic · [175] second <= 60: ``fromisoformat`` itself rejects
60 · [181]/[189]/[224] a ``None`` input raises inside an existing ``try/except Exception`` with the same
outcome (only the log line differs) · [185] ``path_file_id`` 0 cannot come from ``parse_checkout_path`` ·
[198] the truthiness of ``checked_out_now`` is only used in ``if``/``and`` and never exposed · [213]
``domain_id is not None``: with None the first-domain fallback returns the same folders · [221]
``bool(self._my_sid)`` is redundant with the string comparison · [223] ``checked_out_by_other`` is False
at that point of ``writeback``."""
import base64
import json
import subprocess
from pathlib import Path

import pytest

import datev
from datev import config, inapp, transport
from datev.client import DatevConnectClient, _error_from_body, _text
from datev.config import (IAM_PATH, DEFAULT_BASE, basis_dir, iam_base_url, self_signed_allowed,
                          validate_base_url)
from datev.inapp import DatevService, _parse_folders, pick_connection_user, sha256
from datev.provenance import match_entries, parse_checkout_path, provenance_stats
from datev.transport import build_curl_args, make_curl_sso_transport, with_get_retry
from datev.types import DatevConfig, DatevError, DatevMaybeCreated, HttpResponse
from datev.writeback import DECLINED, LOCKED, OK, decide_save_back, valid_provenance

from test_datev_inapp import FakeClient
from test_datev_r4 import FakeProc

GUID = "0a0a0a01-0000-4000-8000-000000000001"
GUID2 = "0b0b0b0b-0000-4000-8000-0000000000ee"
CFG = DatevConfig("https://h/datev/api/dms/v2")


def _spy(status=200, body=b"{}", headers=None):
    calls = []

    def tr(method, url, hdrs, b=None):
        calls.append((method, url, dict(hdrs)))
        return HttpResponse(status, headers or {}, body)
    return tr, calls


# =============================== policy / safety pins ===============================================
@pytest.mark.parametrize("url", [
    "https://your-datev-server.evil.example:58452", "https://your-datev-server2:58452",
    "https://your-datev-server-x", "https://your-datev-serverevil.example:1",
    "https://xyour-datev-server:58452"])
def test_a_lookalike_of_the_default_host_never_gets_dash_k(url):                       # [115]
    assert self_signed_allowed({}, url + "/datev/api/dms/v2") is False


@pytest.mark.parametrize("url", ["https://your-datev-server:58452", "https://YOUR-DATEV-SERVER:1/x",
                                 "https://localhost:1", "https://127.0.0.1:1", "https://[::1]:1"])
def test_the_default_host_and_loopback_keep_the_self_signed_default(url):
    assert self_signed_allowed({}, url) is True


@pytest.mark.parametrize("value", [0, 1, "", "false", "true", "0", [], {}, None, 0.0, [False]])
def test_a_non_bool_verify_tls_never_turns_tls_verification_off(value):               # [114]
    """Strict bool semantics: only the JSON booleans decide. Anything else is ignored (the host default
    policy applies), so ``0`` / ``""`` / ``"false"`` on an arbitrary host must NOT mean 'skip verification'."""
    cfg = {"verify_tls": value}
    assert self_signed_allowed(cfg, "https://other.example:1") is False
    assert self_signed_allowed(cfg, "https://localhost:1") is True       # ignored -> loopback default


def test_only_a_real_bool_verify_tls_decides():
    assert self_signed_allowed({"verify_tls": False}, "https://other.example:1") is True
    assert self_signed_allowed({"verify_tls": True}, "https://localhost:1") is False
    assert self_signed_allowed({"verify_tls": True}, "https://your-datev-server:58452") is False


@pytest.mark.parametrize("key", ["authorization", "AUTHORIZATION", "Authorization", "aUtHoRiZaTiOn"])
def test_an_authorization_header_is_never_forwarded_in_any_case(key):                 # [7]
    args = build_curl_args("GET", "https://h/x", {key: "Basic zzz", "X-Keep": "1"}, False, "/o")
    flat = " ".join(args).lower()
    assert "basic zzz" not in flat and "authorization" not in flat
    assert "X-Keep: 1" in args


@pytest.mark.parametrize("confirmed", [None, 0, "", False, [], 0.0])
def test_a_falsy_user_confirmation_declines(confirmed):                                # [141]
    assert _decide(user_confirmed=confirmed) == DECLINED


@pytest.mark.parametrize("confirmed", [True, 1, "yes"])
def test_a_truthy_user_confirmation_proceeds(confirmed):
    assert _decide(user_confirmed=confirmed) == OK


@pytest.mark.parametrize("other", [1, "x", True, [0], 2.5])
def test_a_truthy_other_checkout_locks(other):                                         # [142]
    assert _decide(checked_out_by_other_now=other) == LOCKED


@pytest.mark.parametrize("other", [None, 0, "", False])
def test_a_falsy_other_checkout_does_not_lock(other):
    assert _decide(checked_out_by_other_now=other) == OK


def _decide(**over):
    kw = dict(user_confirmed=True, checked_out_by_other_now=False, open_change_dt="t",
              remote_change_dt="t", opened_sha256="h", remote_sha256="h")
    kw.update(over)
    return decide_save_back(**kw)


@pytest.mark.parametrize("sid", ["٣", "١٢٣", "１２", "²", "3\n", " 3", "3 ", "", "-3", "x"])
def test_valid_provenance_rejects_non_ascii_or_malformed_numeric_ids(sid):             # [134]
    prov = {"doc_guid": GUID, "file_id": 5, "structure_item_id": sid}
    assert valid_provenance(prov) is False


def test_valid_provenance_accepts_ascii_numeric_id_strings():
    for sid in ("3", "9085416", 3, None):
        assert valid_provenance({"doc_guid": GUID, "file_id": 5, "structure_item_id": sid}) is True


@pytest.fixture
def connect_env(tmp_path, monkeypatch):
    """connect() with a fake curl transport factory that records ``allow_self_signed``."""
    monkeypatch.setattr(config, "basis_dir", lambda: tmp_path)
    seen = []

    def factory(allow_self_signed=False, *a, **k):
        seen.append(allow_self_signed)
        return lambda method, url, headers, body=None: HttpResponse(200, {}, b'{"feature":"DokAb"}')
    monkeypatch.setattr(transport, "make_curl_sso_transport", factory)

    def go(file_text=None, override=None):
        if file_text is not None:
            (tmp_path / "datev.config.json").write_text(file_text, encoding="utf-8")
        svc = DatevService.connect({"dms_base_url": override} if override else {}, my_sid="S-1")
        assert svc._client._cfg.allow_self_signed is seen[-1]       # the client config carries the same value
        return seen[-1]
    return go


def test_connect_wires_the_self_signed_policy_into_transport_and_config(connect_env):  # [187]
    assert connect_env(override="https://other.example:1") is False
    assert connect_env(override="https://localhost:1") is True
    assert connect_env(override="https://your-datev-server:58452") is True
    assert connect_env() is True                                         # no file, no override: default host
    assert connect_env('{"verify_tls": false}', "https://other.example:1") is True
    assert connect_env('{"verify_tls": true}', "https://localhost:1") is False
    assert connect_env('{"verify_tls": 0}', "https://other.example:1") is False


def test_basic_header_uses_standard_not_urlsafe_base64():                              # [77]
    tr, calls = _spy()
    DatevConnectClient(DatevConfig("https://h/d", username="u?", password="p>>>~~~"), tr).get_info()
    sent = calls[0][2]["Authorization"]
    token = sent.split(" ", 1)[1]
    assert "+" in token and "-" not in token                              # the guard: this input needs '+'
    assert token == base64.b64encode(b"u?:p>>>~~~").decode("ascii")
    assert base64.b64decode(token, validate=True) == b"u?:p>>>~~~"
    tr2, calls2 = _spy()
    DatevConnectClient(DatevConfig("https://h/d", username="a", password="??????"), tr2).get_info()
    token2 = calls2[0][2]["Authorization"].split(" ", 1)[1]
    assert "/" in token2 and "_" not in token2                            # '/' (not '_') for 0b111111
    assert token2 == base64.b64encode(b"a:??????").decode("ascii")


@pytest.mark.parametrize("url", ["https://h/a%41b", "https://h/%2e%2e", "https://h?q=%41", "https://h%2e:1",
                                 "https://h/%", "https://h/a\\b", "https://h/a;b"])
def test_base_url_refuses_percent_backslash_and_semicolon(url):                        # [102]
    with pytest.raises(DatevError):
        validate_base_url(url)


# =============================== other real gaps =====================================================
def test_the_iam_base_path_is_pinned_and_list_users_uses_it():                         # [119]
    assert IAM_PATH == "/datev/api/iam/v1"
    assert iam_base_url("https://h:1/datev/api/dms/v2") == "https://h:1/datev/api/iam/v1"
    tr, calls = _spy(body=b"[]")
    DatevConnectClient(CFG, tr).list_users()
    assert calls[0][1] == "https://h/datev/api/iam/v1/users"


def test_basis_dir_default_is_the_folder_that_contains_the_package(monkeypatch):       # [117]
    monkeypatch.delenv("DATEV_CONFIG_DIR", raising=False)
    monkeypatch.setattr("sys.frozen", False, raising=False)
    got = basis_dir()
    assert got == Path(datev.__file__).resolve().parent.parent
    assert (got / "datev" / "config.py").is_file()


def test_master_data_base_parameter_is_honoured_and_defaults_to_the_derived_one():     # [56]
    tr, calls = _spy(body=b"[]")
    DatevConnectClient(CFG, tr, master_data_base="https://md.example:9/custom/").list_clients()
    assert calls[0][1] == "https://md.example:9/custom/clients"
    DatevConnectClient(CFG, tr).list_clients()
    assert calls[1][1] == "https://h/datev/api/master-data/v1/clients"


@pytest.mark.parametrize("path", ["C:\\x\\" + GUID + "\\\\123", "C:\\\\x\\" + GUID + "\\\\\\123",
                                  "C:/x//" + GUID + "//123", "C:\\x\\" + GUID + "\\123\\\\"])
def test_checkout_path_tolerates_empty_segments(path):                                 # [144]
    assert parse_checkout_path(path) == {"doc_guid": GUID, "file_id": 123}


def test_checkout_path_with_empty_segments_in_the_dokorg_shape():
    assert parse_checkout_path("C:\\x\\" + GUID + "\\\\9085416\\\\Rechnung") == {
        "doc_guid": GUID, "file_id": 9085416}


def test_provenance_stats_of_an_empty_set_is_all_zero():                               # [151]
    assert provenance_stats([]) == {"files": 0, "unique_size": 0, "unique_title": 0, "unique_name": 0,
                                    "unique_size_title": 0, "worst_size_collision": 0,
                                    "worst_title_collision": 0}


def test_match_entries_treats_zero_and_empty_string_as_values_not_as_absent():         # [153][154]
    entries = [{"size": 0, "name": "", "desc": ""}, {"size": 5, "name": "a", "desc": "t"},
               {"size": 0, "name": "b"}, {"size": 7}]
    assert match_entries(entries, size=0) == [entries[0], entries[2]]
    assert match_entries(entries, name="") == [entries[0], entries[3]]      # a missing name counts as ""
    assert match_entries(entries, title="") == [entries[0], entries[2], entries[3]]
    assert match_entries(entries, size=0, name="") == [entries[0]]
    assert match_entries(entries) == entries


def test_placement_ids_of_zero_are_kept():                                             # [169][170]
    out = _parse_folders([{"id": 0, "name": "F0", "registers": [{"id": 0, "name": "R0"}, {"id": 3, "name": "R3"}]},
                          {"id": None, "name": "dropped"}])
    assert out == [{"id": 0, "name": "F0", "registers": [{"id": 0, "name": "R0"}, {"id": 3, "name": "R3"}]}]


def test_list_clients_sorts_by_number_then_name():                                     # [210]
    class C(FakeClient):
        def list_clients(self):
            return [{"id": "a", "number": "20", "name": "Aaa"}, {"id": "b", "number": "10", "name": "Zzz"},
                    {"id": "c", "number": "10", "name": "Mmm"}]
    assert [(r["number"], r["name"]) for r in DatevService(C()).list_clients()] == [
        ("10", "Mmm"), ("10", "Zzz"), ("20", "Aaa")]


def test_file_document_provenance_carries_the_client_guid_and_source_name():          # [218]
    fc = FakeClient(created_id=GUID)
    res = DatevService(fc).file_document(b"%PDF", client_guid=GUID2, description="d", user_guid=GUID,
                                         structure_name="x.pdf")
    assert res["provenance"]["correspondence_partner_guid"] == GUID2
    assert res["provenance"]["source_name"] == "x.pdf"
    assert res["provenance"]["doc_guid"] == GUID


def test_capture_provenance_ignores_a_bool_server_file_id():                           # [194]
    fc = FakeClient(document={"change_date_time": "t"},
                    structure_items=[{"id": 5, "document_file_id": True}])
    prov, _ = DatevService(fc).capture_provenance("C:\\x\\" + GUID + "\\123", b"%PDF")
    assert prov["file_id"] == 123 and prov["structure_item_id"] == 5


@pytest.mark.parametrize("value,expected", [(1, True), ("yes", True), (True, True), (0, False),
                                            (None, False), ("", False)])
def test_baseline_checked_out_flag_is_a_real_bool(value, expected):                    # [193]
    fc = FakeClient(document={"change_date_time": "t", "checked_out": value},
                    structure_items=[{"id": 5, "document_file_id": 123}])
    _, baseline = DatevService(fc).capture_provenance("C:\\x\\" + GUID + "\\123", b"%PDF")
    assert baseline["was_checked_out_at_open"] is expected


def test_a_sid_matched_user_without_an_id_falls_through_to_the_next_active_user():     # [163]
    users = [{"id": None, "display_name": "me", "linked_windows_identity": {"value": "S-1-5-9"}},
             {"id": "", "name": "me2", "linked_windows_identity": {"value": "s-1-5-9"}},
             {"id": GUID2, "display_name": "other", "active": True}]
    got = pick_connection_user(users, "S-1-5-9")
    assert got["id"] == GUID2 and got["name"] == "other"


def test_user_display_name_wins_over_name():                                           # [164]
    got = pick_connection_user([{"id": GUID, "display_name": "Display", "name": "Plain"}])
    assert got["name"] == "Display"
    got = pick_connection_user([{"id": GUID, "display_name": "", "name": "Plain"}])
    assert got["name"] == "Plain"


# --- transport ----------------------------------------------------------------------------------
def test_curl_is_asked_for_a_compressed_response():                                    # [6]
    assert "--compressed" in build_curl_args("GET", "https://h/x", {}, False, "/o")


def test_501_is_a_final_answer_not_a_transient_status():                               # [17]
    for status, calls_expected in ((501, 1), (503, 2), (500, 2), (404, 1)):
        calls = []

        def once(m, u, h, b=None, status=status):
            calls.append(1)
            return HttpResponse(status, {}, b"")
        with_get_retry(once, sleep=lambda s: None)("GET", "u", {})
        assert len(calls) == calls_expected, status


def _run(monkeypatch, method, rc, status, body=b"par"):
    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        p = FakeProc(rc, status=status, body=body)
        p.attach(args, stdout, stderr)
        return p
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    return make_curl_sso_transport(curl="curl")(method, "https://h/x", {}, None if method == "GET" else b"{}")


@pytest.mark.parametrize("rc", [-9, -11, -15])
def test_a_signal_killed_curl_is_an_error_even_with_a_status(monkeypatch, rc):          # [25]
    with pytest.raises(DatevError):
        _run(monkeypatch, "GET", rc, b"200 0.1 0")
    with pytest.raises(DatevError):
        _run(monkeypatch, "POST", rc, b"401 0.1 2")


def test_curl_is_started_without_a_console_window(monkeypatch):                         # [36]
    seen = []
    monkeypatch.setattr(transport, "_NO_WINDOW", 0x08000000)

    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=None):
        seen.append(creationflags)
        p = FakeProc(0, status=b"200 0.1 0")
        p.attach(args, stdout, stderr)
        return p
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    make_curl_sso_transport(curl="curl")("GET", "https://h/x", {})
    assert seen == [0x08000000]


# --- client -------------------------------------------------------------------------------------
def test_text_of_none_is_empty_and_a_bytearray_decodes():                              # [48] ([46] as a bonus)
    assert _text(None) == "" and _text(b"") == "" and _text("x") == "x"
    assert _text(bytearray(b"ab")) == "ab" and _text(b"\xff") == "\ufffd"
    tr = lambda m, u, h, b=None: HttpResponse(200, {}, None)
    assert DatevConnectClient(CFG, tr).get_document_raw("1")["raw_body"] == ""


def test_an_overlong_error_text_ends_with_an_ellipsis_and_keeps_the_full_body():        # [52]
    err = _error_from_body("x" * 600, 400, "n")
    assert str(err) == "x" * 500 + "…" and err.body == "x" * 600
    assert str(_error_from_body("x" * 500, 400, "n")) == "x" * 500       # exactly at the cap: untouched


def test_resolve_client_guid_returns_the_servers_number_untouched():                   # [63]
    body = json.dumps([{"id": GUID, "number": 10001, "name": "A"}]).encode()
    tr, _ = _spy(body=body)
    got = DatevConnectClient(CFG, tr).resolve_client_guid(" 10001 ")
    assert got == {"guid": GUID, "name": "A", "number": 10001} and type(got["number"]) is int
    tr2, _ = _spy(body=json.dumps([{"id": GUID, "number": " 7 ", "name": "B"}]).encode())
    assert DatevConnectClient(CFG, tr2).resolve_client_guid("7")["number"] == " 7 "


@pytest.mark.parametrize("fid", [0, "0", "", False])
def test_a_falsy_file_id_in_the_upload_answer_is_an_invalid_id(fid):                   # [64] (message differs)
    tr, _ = _spy(body=json.dumps({"id": fid}).encode())
    with pytest.raises(DatevError, match="Ungültige document_file_id"):
        DatevConnectClient(CFG, tr).upload_document_file(b"%PDF")


def test_maybe_created_keeps_the_status_and_the_server_body():                         # [67]
    tr, _ = _spy(503, b"upstream down")
    with pytest.raises(DatevMaybeCreated) as ei:
        DatevConnectClient(CFG, tr).create_document({"x": 1})
    assert ei.value.status == 503 and ei.value.body == "upstream down"


@pytest.mark.parametrize("status", [200, 204, 206])
def test_get_document_raw_passes_the_http_status_through(status):                      # [75]
    tr, _ = _spy(status, b"raw", {"location": "L"})
    assert DatevConnectClient(CFG, tr).get_document_raw("1") == {
        "http_status": status, "raw_body": "raw", "location": "L"}


def test_an_empty_json_body_is_none():                                                 # [78]
    tr, _ = _spy(200, b"")
    assert DatevConnectClient(CFG, tr).get_info() is None


def test_unparseable_json_error_keeps_status_and_body():                               # [79]
    tr, _ = _spy(200, b"<html>")
    with pytest.raises(DatevError) as ei:
        DatevConnectClient(CFG, tr).get_info()
    assert ei.value.status == 200 and ei.value.body == "<html>"


def test_list_clients_and_list_users_name_themselves_in_a_json_error():                # [85]
    tr, _ = _spy(200, b"<html>")
    c = DatevConnectClient(CFG, tr)
    with pytest.raises(DatevError, match="clients"):
        c.list_clients()
    with pytest.raises(DatevError, match="users"):
        c.list_users()
