# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r2 R2-3..R2-8: 3xx, envelope edge cases, ids, Location, deep JSON, curl cleanup."""
import glob
import json
import os
import stat
import sys
import tempfile

import pytest

from datev import transport
from datev.client import DatevConnectClient
from datev.inapp import DatevService
from datev.transport import make_curl_sso_transport
from datev.types import DatevConfig, DatevError, HttpResponse

from test_datev_inapp import FakeClient

CFG = DatevConfig(base_url="https://h:1/datev/api/dms/v2")
GUID = "0a0a0a01-0000-4000-8000-000000000001"


def _client(status, body=b"", headers=None):
    return DatevConnectClient(
        CFG, lambda m, u, h, b=None: HttpResponse(status, headers or {}, body))


# --- R2-3 --------------------------------------------------------------------
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308, 399])
def test_every_3xx_is_rejected(status):
    with pytest.raises(DatevError):
        _client(status, b"", {"location": "https://elsewhere/"}).get_info()


# --- R2-4 --------------------------------------------------------------------
def test_envelope_behind_a_utf8_bom_is_detected():
    with pytest.raises(DatevError):
        _client(200, b'\xef\xbb\xbf{"error":"x"}').update_structure_item(GUID, 1, 2)
    with pytest.raises(DatevError):
        _client(200, b'\xef\xbb\xbf{"error_description":"x"}').delete_document(GUID)


def test_null_error_field_on_put_and_delete_success_is_not_an_error():
    assert _client(200, b'{"id":1,"error":null}').update_structure_item(GUID, 1, 2)[
        "http_status"] == 200
    assert _client(200, b'{"error":null,"error_description":null}').delete_document(GUID)[
        "http_status"] == 200


# --- R2-5 --------------------------------------------------------------------
@pytest.mark.parametrize("dfid", ["\u00b2", "\uff11\uff12", "1\u00b2"])
def test_capture_provenance_non_ascii_digit_file_id_does_not_raise(dfid):
    client = FakeClient(
        document={"change_date_time": "t0", "checked_out": False},
        structure_items=[{"id": "5", "document_file_id": dfid}])
    path = rf"C:\Temp\DATEV\{GUID}\77.pdf"
    prov, _ = DatevService(client).capture_provenance(path, b"%PDF")
    assert prov["file_id"] == 77            # not overridden by the odd server value


@pytest.mark.parametrize("bad", [b'{"id":true}', b'{"id":12.0}', '{"id":"１２"}'.encode(),
                                 b'{"id":"' + b"9" * 5000 + b'"}', b'{"id":"5\\n"}', b'{"id":[1]}'])
def test_upload_rejects_odd_ids(bad):
    with pytest.raises(DatevError):
        _client(200, bad).upload_document_file(b"%PDF")


def test_upload_accepts_int_and_ascii_digit_string():
    assert _client(200, b'{"id": 42}').upload_document_file(b"x") == 42
    assert _client(200, b'{"id": "42"}').upload_document_file(b"x") == 42


@pytest.mark.parametrize("sid,fid", [("5\n", 2), (True, 2), (5.0, 2), ("\u00b2", 2),
                                     (5, True), (5, "9" * 5000), ("9" * 5000, 2)])
def test_update_structure_item_rejects_odd_ids(sid, fid):
    with pytest.raises(DatevError):
        _client(204).update_structure_item(GUID, sid, fid)


def test_update_structure_item_accepts_int_and_digit_string():
    assert _client(204).update_structure_item(GUID, "5", "9")["http_status"] == 204


# --- R2-6 --------------------------------------------------------------------
@pytest.mark.parametrize("suffix", ["?x=1", "#frag", "/?x=1", "?a=1#b"])
def test_location_id_strips_query_and_fragment(suffix):
    loc = f"https://h/datev/api/dms/v2/documents/{GUID}{suffix}"
    doc = _client(201, b"", {"location": loc}).create_document({})
    assert doc["id"] == GUID


# --- R2-7 --------------------------------------------------------------------
def test_deeply_nested_json_is_a_datev_error():
    with pytest.raises(DatevError):
        _client(200, b"[" * 200000).get_info()
    with pytest.raises(DatevError):
        _client(201, b"[" * 200000).create_document({})
    # an object-shaped deep body on PUT/DELETE: the envelope probe must not blow up either
    assert _client(200, b'{"a":' * 200000).delete_document(GUID)["http_status"] == 200


# --- R2-8 --------------------------------------------------------------------
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell")


@pytest.fixture(autouse=True)
def _private_tempdir(tmp_path, monkeypatch):
    """R10-2: the leftover checks must only see THIS test's temp files, never those of another
    process sharing the system temp dir (parallel CI / pytest-xdist)."""
    d = tmp_path / "systmp"
    d.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(d))
    return d


@posix_only
def test_curl_is_killed_on_keyboard_interrupt(tmp_path, monkeypatch):
    pidfile = tmp_path / "pid"
    script = tmp_path / "slowcurl.sh"
    script.write_text(f"#!/bin/sh\necho $$ > {pidfile}\nexec sleep 30\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    t = make_curl_sso_transport(curl=str(script), timeout=20)
    procs = []
    real = transport.subprocess.Popen

    class Spy(real):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            procs.append(self)

        def wait(self, timeout=None):
            if timeout is not None and not getattr(self, "_boom", False):
                self._boom = True
                import time
                for _ in range(100):           # let the script start
                    if pidfile.exists() and pidfile.read_text().strip():
                        break
                    time.sleep(0.02)
                raise KeyboardInterrupt
            return super().wait(timeout)

    monkeypatch.setattr(transport.subprocess, "Popen", Spy)
    before = set(glob.glob(os.path.join(tempfile.gettempdir(), "datevprobe_*")))
    with pytest.raises(KeyboardInterrupt):
        t("GET", "https://h/x", {}, None)
    assert procs and procs[0].poll() is not None           # curl was killed and reaped
    assert set(glob.glob(os.path.join(tempfile.gettempdir(), "datevprobe_*"))) <= before
