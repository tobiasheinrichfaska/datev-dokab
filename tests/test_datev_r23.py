"""Round 23: lock timeout / key normalisation, backup replace retry, byte decoding, shared regexes, docs."""
import os
import re
import subprocess
import threading
from pathlib import Path

import pytest

import datev
from datev import client as _client_mod, config, inapp, provenance, transport, types, verdicts
from datev.inapp import DatevService, _DOC_LOCKS, _doc_lock, _write_backup_atomic
from datev.types import DatevError

from test_datev_inapp import GUID, FakeClient, _connected

ROOT = Path(datev.__file__).parent.parent


# --- 1. per-document lock ---------------------------------------------------------------------------------
@pytest.mark.parametrize("variant", ["abc", "ABC", "  abc  ", "{abc}", "{ABC}", " {Abc} ", "{ abc }"])
def test_lock_key_is_normalised(variant):
    with _doc_lock("abc"):
        assert list(_DOC_LOCKS) == ["abc"]
        with _doc_lock(variant, timeout=0.01) as got:     # the SAME document: not acquirable
            assert got is False
        assert list(_DOC_LOCKS) == ["abc"]
    assert not _DOC_LOCKS


def test_lock_timeout_none_blocks_until_released():
    got = []
    release = threading.Event()
    held = threading.Event()

    def holder():
        with _doc_lock("D"):
            held.set()
            release.wait(5)

    t = threading.Thread(target=holder)
    t.start()
    held.wait(5)

    def waiter():
        with _doc_lock("{d}") as ok:
            got.append(ok)
    w = threading.Thread(target=waiter)
    w.start()
    w.join(0.2)
    assert w.is_alive() and not got          # still blocked (the default waits forever)
    release.set()
    t.join(5)
    w.join(5)
    assert got == [True] and not _DOC_LOCKS


def test_lock_timeout_expiry_leaves_registry_clean_and_acquires_when_free():
    with _doc_lock("x"):
        with _doc_lock("x", timeout=0) as got:
            assert got is False
    with _doc_lock("x", timeout=0.5) as got:
        assert got is True
    assert not _DOC_LOCKS


def test_writeback_busy_verdict_does_not_touch_the_server(tmp_path):
    client, prov, baseline = _connected()
    calls = []
    for name in ("get_document", "get_document_file", "list_structure_items", "upload_document_file",
                 "update_structure_item"):
        orig = getattr(client, name)
        setattr(client, name, lambda *a, _n=name, _o=orig, **k: calls.append(_n) or _o(*a, **k))
    svc = DatevService(client)
    with _doc_lock(GUID):
        res = svc.writeback(prov, baseline, b"%PDF edited", backup_dir=str(tmp_path), lock_timeout=0.05)
    assert res["ok"] is False and res["verdict"] == verdicts.BUSY == "busy"
    assert calls == [] and client.uploaded == [] and client.puts == []
    assert list(tmp_path.iterdir()) == []
    assert not _DOC_LOCKS
    # the lock is free again: the same call now goes through
    assert svc.writeback(prov, baseline, b"%PDF edited", lock_timeout=0.05)["verdict"] == "ok"


def test_writeback_busy_matches_braced_uppercase_guid(tmp_path):
    client, prov, baseline = _connected()
    with _doc_lock("{" + GUID.upper() + "}"):
        res = DatevService(client).writeback(prov, baseline, b"x", lock_timeout=0.01)
    assert res["verdict"] == "busy"


@pytest.mark.parametrize("bad", [True, -1, "1", float("nan"), float("inf"), [1]])
def test_writeback_rejects_a_bad_lock_timeout_before_the_server(bad):
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"x", lock_timeout=bad)
    assert res["ok"] is False and res["verdict"] == "error"
    assert client.uploaded == [] and client.puts == []


def test_writeback_lock_timeout_default_is_none_and_still_ok():
    client, prov, baseline = _connected()
    assert DatevService(client).writeback(prov, baseline, b"x")["verdict"] == "ok"
    import inspect
    assert inspect.signature(DatevService.writeback).parameters["lock_timeout"].default is None


def test_busy_verdict_constants():
    assert verdicts.BUSY == "busy" and datev.VERDICT_BUSY == "busy"
    assert "VERDICT_BUSY" in datev.__all__ and "BUSY" in verdicts.__all__
    assert "busy" in verdicts.ALL_VERDICTS and len(verdicts.ALL_VERDICTS) == 12


def test_non_reentrant_lock_with_timeout_returns_busy_instead_of_deadlock():
    client, prov, baseline = _connected()
    svc = DatevService(client)
    inner = []
    orig = client.get_document

    def reenter(doc_id):
        if not inner:
            inner.append(svc.writeback(prov, baseline, b"y", lock_timeout=0.05))
        return orig(doc_id)
    client.get_document = reenter
    assert svc.writeback(prov, baseline, b"x")["verdict"] == "ok"
    assert inner[0]["verdict"] == "busy"


# --- 2. os.replace retry ----------------------------------------------------------------------------------
def _flaky_replace(monkeypatch, failures, exc=PermissionError):
    real = os.replace
    state = {"calls": 0}

    def replace(a, b):
        state["calls"] += 1
        if state["calls"] <= failures:
            raise exc(13 if exc is PermissionError else 5, "sharing violation")
        return real(a, b)
    monkeypatch.setattr(os, "replace", replace)
    return state


@pytest.mark.parametrize("failures", [0, 1, 4])
def test_backup_replace_retries_on_permission_error(tmp_path, monkeypatch, failures):
    state = _flaky_replace(monkeypatch, failures)
    sleeps = []
    target = tmp_path / "b.pdf"
    _write_backup_atomic(str(target), b"data", _sleep=sleeps.append)
    assert target.read_bytes() == b"data"
    assert state["calls"] == failures + 1
    assert len(sleeps) == failures
    assert sleeps == sorted(sleeps) and all(0 < s <= 1 for s in sleeps)
    assert [p.name for p in tmp_path.iterdir()] == ["b.pdf"]


def test_backup_replace_gives_up_after_five_attempts(tmp_path, monkeypatch):
    state = _flaky_replace(monkeypatch, 99)
    sleeps = []
    target = tmp_path / "b.pdf"
    target.write_bytes(b"old")
    with pytest.raises(PermissionError):
        _write_backup_atomic(str(target), b"new", _sleep=sleeps.append)
    assert state["calls"] == 5 and len(sleeps) == 4
    assert target.read_bytes() == b"old" and [p.name for p in tmp_path.iterdir()] == ["b.pdf"]


def test_backup_replace_does_not_retry_other_errors(tmp_path, monkeypatch):
    state = _flaky_replace(monkeypatch, 99, exc=OSError)
    with pytest.raises(OSError):
        _write_backup_atomic(str(tmp_path / "b.pdf"), b"x", _sleep=lambda s: pytest.fail("slept"))
    assert state["calls"] == 1


def test_writeback_persistent_permission_error_is_backup_failed(tmp_path, monkeypatch):
    _flaky_replace(monkeypatch, 99)
    monkeypatch.setattr(inapp.time, "sleep", lambda s: None)
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"x", backup_dir=str(tmp_path))
    assert res["verdict"] == "backup_failed" and client.uploaded == [] and client.puts == []


# --- 3. byte decoding -------------------------------------------------------------------------------------
@pytest.mark.parametrize("raw,expected", [
    (b'"D\\u","S-1-5-21-1-2-3-1001"\r\n', "S-1-5-21-1-2-3-1001"),
    (b'"D\\M\xfcller","S-1-5-21-7"\r\n', "S-1-5-21-7"),          # an OEM / ANSI umlaut in the account name
    (b'"\xff\xfe","S-1-5-21-8"', "S-1-5-21-8"),
    (b"", None), (None, None)])
def test_whoami_output_is_decoded_as_ascii_ignoring_errors(monkeypatch, raw, expected):
    seen = {}

    def run(args, **kw):
        seen.update(kw)

        class R:
            stdout = raw
        return R()
    monkeypatch.setattr(subprocess, "run", run)
    assert inapp._current_user_sid() == expected
    assert not seen.get("text") and "encoding" not in seen        # bytes are captured, never text-decoded by run


def test_curl_stderr_decoding_prefers_utf8_then_cp1252():
    assert transport._decode_stderr("Fehler: Größe".encode("utf-8")) == "Fehler: Größe"
    assert transport._decode_stderr("Fehler: Größe".encode("cp1252")) == "Fehler: Größe"
    assert transport._decode_stderr(b"bad \x81 byte") == "bad � byte"      # undefined in cp1252: replaced
    assert transport._decode_stderr(b"") == ""


def test_curl_transport_surfaces_a_cp1252_stderr(monkeypatch, tmp_path):
    msg = "Verbindung zu Gr\xf6\xdfe verweigert".encode("cp1252")

    class P:
        returncode = 7

        def __init__(self, args, stdin=None, stdout=None, stderr=None, creationflags=0):
            stdout.write(b"000 0 0")
            stderr.write(msg)

        def wait(self, timeout=None):
            return 7
    monkeypatch.setattr(transport.subprocess, "Popen", P)
    t = transport.make_curl_sso_transport(curl="curl.exe")
    with pytest.raises(DatevError) as e:
        t("POST", "https://h/x", {}, b"x")
    assert "Größe" in str(e.value)


# --- 4. shared regexes ------------------------------------------------------------------------------------
def test_guid_and_num_id_regexes_are_defined_once():
    from datev import client, provenance, writeback
    assert inapp._GUID_RE is client._GUID_RE is provenance._GUID_RE is writeback._GUID_RE is types.GUID_RE
    assert writeback._NUM_ID_RE is types.NUM_ID_RE is client._ASCII_INT is provenance._FILE_ID_RE
    for name in ("client", "inapp", "provenance", "writeback"):
        src = (ROOT / "datev" / f"{name}.py").read_text(encoding="utf-8")
        assert "[0-9a-fA-F]{8}-" not in src, name


# --- 7./8./9. docs ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("obj", [provenance.provenance_stats, provenance.match_entries,
                                 DatevService.resolve_client,
                                 config.resolve_auth_mode])
def test_host_api_docstring_note(obj):
    assert "host api (no in-package caller)" in (obj.__doc__ or "").lower()


def test_types_lists_every_control_character_regex():
    src = (ROOT / "datev" / "types.py").read_text(encoding="utf-8")
    for name in ("_CONTROL", "_BAD_LOCATION", "_CTRL_LOCATION", "_BAD_VALUE", "_BAD_URL", "ord(c)"):
        assert name in src.split("@dataclass")[0], name


def test_contributing_has_test_layout():
    text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "Test layout" in text and "mutation_gaps" in text


def test_readme_toc_and_quick_start_after_install():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    heads = re.findall(r"^## (.+)$", text, re.M)
    assert heads.index("Quick start (runnable, fake transport)") == heads.index("Install") + 1
    assert text.index("Contents") < text.index("## Requirements")
    for h in [h for h in heads if h != "Contents"]:
        anchor = re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-")
        assert f"(#{anchor})" in text, h
    assert "LongPathsEnabled" in text and "backup_failed" in text
