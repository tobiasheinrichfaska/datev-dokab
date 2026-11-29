"""Round 21 fixes."""
import json
import os

import pytest

from datev import transport
from datev.client import DatevConnectClient, _error_from_body
from datev.inapp import DatevService
from datev.transport import (DEFAULT_MAX_RESPONSE_BYTES, build_curl_args, make_curl_sso_transport,
                             make_urllib_transport, parse_header_dump)
from datev.types import (DatevConfig, DatevError, DatevMaybeCreated, DatevNotSent,
                         DatevResponseTooLarge, HttpResponse, clean_text)

from test_datev_inapp import FakeClient, GUID, _connected
from test_datev_r4 import FakeProc

CFG = DatevConfig(base_url="https://h/datev/api/dms/v2")
G2 = "0a0a0a01-0000-4000-8000-000000000002"


def _client(transport_fn):
    return DatevConnectClient(CFG, transport_fn)


# --- 1. response size cap ---------------------------------------------------------------------------------
def _run(monkeypatch, method, rc, status, body, cap=100, headers=None):
    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        p = FakeProc(rc, status=status, body=body)
        p.attach(args, stdout, stderr)
        popen.args = args
        return p
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    t = make_curl_sso_transport(curl="curl", max_response_bytes=cap)
    return t(method, "https://h/x", headers or {}, None if method == "GET" else b"{}"), popen


def test_default_cap_is_documented_and_large_enough_for_pdfs():
    assert DEFAULT_MAX_RESPONSE_BYTES == 256 * 1024 * 1024


def test_curl_gets_max_filesize_and_octet_stream_is_not_compressed():
    a = build_curl_args("GET", "https://h/x", {}, False, "/o", max_filesize=123)
    assert a[a.index("--max-filesize") + 1] == "123" and "--compressed" in a
    b = build_curl_args("GET", "https://h/x", {"Accept": "application/octet-stream"}, False, "/o")
    assert "--compressed" not in b and "--max-filesize" not in b


def test_body_over_cap_is_rejected_after_download_before_reading(monkeypatch):
    reads = []
    real_open = open

    def spy_open(path, mode="r", *a, **k):
        if "datevprobe_out_" in str(path) and "r" in mode:
            reads.append(path)
        return real_open(path, mode, *a, **k)
    monkeypatch.setattr("builtins.open", spy_open)
    with pytest.raises(DatevResponseTooLarge) as ei:
        _run(monkeypatch, "GET", 0, b"200 0.1 0", b"x" * 101)
    assert ei.value.status is None and not isinstance(ei.value, DatevNotSent)
    assert reads == []


def test_body_at_cap_is_fine(monkeypatch):
    res, popen = _run(monkeypatch, "GET", 0, b"200 0.1 0", b"x" * 100)
    assert res.status == 200 and len(res.body) == 100
    assert popen.args[popen.args.index("--max-filesize") + 1] == "100"


def test_curl_exit_63_is_too_large_even_with_a_status(monkeypatch):
    with pytest.raises(DatevResponseTooLarge):
        _run(monkeypatch, "GET", 63, b"200 0.1 0", b"")


@pytest.mark.parametrize("bad", [0, -1, None, True, "5", 1.5])
def test_cap_parameter_validated(bad):
    with pytest.raises(DatevError):
        make_curl_sso_transport(curl="curl", max_response_bytes=bad)
    with pytest.raises(DatevError):
        make_urllib_transport(max_response_bytes=bad)


def test_too_large_get_is_not_retried():
    calls = []

    def once(m, u, h, b=None):
        calls.append(1)
        raise DatevResponseTooLarge("big")
    with pytest.raises(DatevResponseTooLarge):
        transport.with_get_retry(once, sleep=lambda s: None)("GET", "u", {})
    assert len(calls) == 1


def test_too_large_write_response_is_maybe_sent_not_not_sent():
    def big(*a):
        raise DatevResponseTooLarge("big")
    with pytest.raises(DatevMaybeCreated):
        _client(big).create_document({})

    client, prov, baseline = _connected()

    def put(*a, **k):
        raise DatevResponseTooLarge("big")
    client.update_structure_item = put
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["verdict"] == "maybe_written"


def test_urllib_cap(monkeypatch):
    class Resp:
        status = 200
        headers = {}

        def __init__(self, n):
            self.n = n

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):       # honours EOF like a real response (R22-2: the cap reader loops until b"")
            k = self.n if n < 0 else min(self.n, n)
            self.n -= k
            return b"x" * k
    for size, ok in ((10, True), (11, False)):
        t = make_urllib_transport(max_response_bytes=10)
        monkeypatch.setattr(transport.urllib.request.OpenerDirector, "open",
                            lambda self, req, timeout=None, size=size: Resp(size))
        if ok:
            assert len(t("GET", "https://h/x", {}).body) == 10
        else:
            with pytest.raises(DatevResponseTooLarge):
                t("GET", "https://h/x", {})


# --- 2. sanitised server text -----------------------------------------------------------------------------
def test_clean_text_escapes_controls():
    out = clean_text("a\x1b[31m\r\nb\u2028\u2029\x85\x00\x7fc\td")
    assert all(ch not in out for ch in "\x1b\r\n\u2028\u2029\x85\x00\x7f\t")
    assert "\\x1b" in out and "\\u2028" in out and out.endswith("c d")
    assert "\\x0d" not in out and "\\x0a" not in out     # (R22-5) CR/LF/CRLF are one space now
    assert clean_text("plain ä") == "plain ä"
    assert clean_text(ValueError("a\nb")) == "a b"


def test_error_from_body_sanitised_but_body_raw():
    text = json.dumps({"error_description": "bad\r\nINJECT\x1b[2J\u2028x"})
    e = _error_from_body(text, 400, "x")
    assert "\n" not in str(e) and "\x1b" not in str(e) and "\u2028" not in str(e) and "INJECT" in str(e)
    assert e.body == text


def test_curl_stderr_sanitised(monkeypatch):
    def popen(args, stdin=None, stdout=None, stderr=None, creationflags=0):
        p = FakeProc(6, status=b"000 0 0", err=b"curl: (6) host\r\nFAKE LOG\x1b[1m")
        p.attach(args, stdout, stderr)
        return p
    monkeypatch.setattr(transport.subprocess, "Popen", popen)
    with pytest.raises(DatevNotSent) as ei:
        make_curl_sso_transport(curl="curl")("GET", "https://h/x", {})
    assert "\r" not in str(ei.value) and "\n" not in str(ei.value) and "\x1b" not in str(ei.value)


def test_inapp_error_and_detail_sanitised():
    client, prov, baseline = _connected()

    def boom(*a, **k):
        raise RuntimeError("x\r\nFORGED\x1b[0m")
    client.get_document = boom
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert "\n" not in res["error"] and "\x1b" not in res["error"] and "FORGED" in res["error"]

    client, prov, baseline = _connected()

    def put(*a, **k):
        raise DatevError("p\nq\x85r")
    client.update_structure_item = put
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["verdict"] == "maybe_written" and "\n" not in res["detail"] and "\x85" not in res["detail"]


# --- 3. header dump / Location ----------------------------------------------------------------------------
def test_parse_header_dump_splits_on_lf_only():
    dump = "HTTP/1.1 201 Created\nX-A: one\x0btwo\x0c\x1c\x85\u2028three\nLocation: /x\n\n"
    out = parse_header_dump(dump)
    assert out["x-a"] == "one\x0btwo\x0c\x1c\x85\u2028three" and out["location"] == "/x"


@pytest.mark.parametrize("loc", ["https://h/d/documents/" + G2 + "\x00", "https://h/documents/" + G2 + "\n",
                                 "https://h/documents/" + "a" * 3000, "http://h/documents/" + G2,
                                 "javascript:alert(1)", "https://h/documents/ " + G2, "https://h/a\u2028/" + G2])
def test_hostile_location_not_returned(loc):
    res = _client(lambda *a: HttpResponse(201, {"location": loc}, b"")).create_document({})
    assert "location" not in res


@pytest.mark.parametrize("loc", ["https://h/datev/documents/" + G2, "/datev/documents/" + G2, "documents/" + G2])
def test_sane_location_returned_and_guid_extracted(loc):
    res = _client(lambda *a: HttpResponse(201, {"location": loc}, b"")).create_document({})
    assert res["location"] == loc and res["id"] == G2


def test_control_char_location_yields_no_id():
    res = _client(lambda *a: HttpResponse(201, {"location": "https://h/x\x00/" + G2}, b"")).create_document({})
    assert "id" not in res and "location" not in res


# --- 4. backup dir symlink ------------------------------------------------------------------------------
def test_symlinked_backup_dir_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unsupported")
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"x", backup_dir=str(link))
    assert res["verdict"] == "backup_failed" and not res["ok"]
    assert client.uploaded == [] and client.puts == [] and list(real.iterdir()) == []


def test_dangling_symlink_backup_dir_refused(tmp_path):
    link = tmp_path / "dangling"
    try:
        os.symlink(tmp_path / "nowhere", link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unsupported")
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"x", backup_dir=str(link))
    assert res["verdict"] == "backup_failed" and client.uploaded == []


def test_normal_and_new_backup_dirs_still_work(tmp_path):
    for d in (tmp_path, tmp_path / "new" / "sub"):
        client, prov, baseline = _connected()
        res = DatevService(client).writeback(prov, baseline, b"x", backup_dir=str(d))
        assert res["ok"] and os.path.isfile(res["backup_path"])


# --- 5. mutation survivors -----------------------------------------------------------------------------
@pytest.mark.parametrize("sid", ["abc", "1e3", True])
def test_writeback_bad_sid_uploads_nothing(sid):
    client, prov, baseline = _connected()
    prov = dict(prov, structure_item_id=sid)
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["ok"] is False and res["verdict"] != "ok"
    assert client.uploaded == [] and client.puts == []


def test_get_document_empty_dict_is_error():
    client, prov, baseline = _connected()
    client.document = {}
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["ok"] is False and res["verdict"] == "error"
    assert client.uploaded == []


def test_resolve_client_guid_skips_bool_number():
    rows = [{"number": True, "id": G2, "name": "bool"}]
    cli = _client(lambda *a: HttpResponse(200, {}, json.dumps(rows).encode()))
    with pytest.raises(DatevError):
        cli.resolve_client_guid("True")
    rows.append({"number": "True", "id": GUID, "name": "real"})
    assert cli.resolve_client_guid("True")["guid"] == GUID


# --- 6. diag text ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("data", [b"", "text", None])
def test_capture_provenance_diag_does_not_say_not_connected(data):
    from datev import _log
    seen = []
    _log.set_diag(seen.append)
    try:
        path = f"C:\\x\\{GUID}\\9085411"
        client = FakeClient()
        res = DatevService(client).capture_provenance(path, data)
    finally:
        _log.set_diag(None)
    assert res == (None, None)
    assert seen
    assert all("not connected" not in m for m in seen)
