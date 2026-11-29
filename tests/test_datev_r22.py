"""Round 22 fixes."""
import os
import re
import stat
import threading
import time
import tracemalloc
from pathlib import Path
from types import SimpleNamespace

import pytest

import datev
from datev import transport, verdicts
from datev.client import DatevConnectClient
from datev.inapp import DatevService, _DOC_LOCKS, _doc_lock, _is_link_stat, _refuse_link_dir
from datev.transport import _read_capped, build_curl_args, make_urllib_transport
from datev.types import DatevConfig, HttpResponse, clean_text

from test_datev_inapp import FakeClient, GUID, _connected

CFG = DatevConfig(base_url="https://h/datev/api/dms/v2")
G2 = "0a0a0a01-0000-4000-8000-000000000002"


# --- 1. serialised writeback ------------------------------------------------------------------------------
class SlowStatefulClient(FakeClient):
    """A server whose state follows the PUT, with a slow upload so two threads really overlap."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.files = {100: self.file_bytes}
        self.n = 0

    def get_document(self, doc_id):
        return dict(self.document)

    def get_document_file(self, file_id):
        return self.files[file_id]

    def list_structure_items(self, doc_id):
        return [dict(i) for i in self.structure_items]

    def upload_document_file(self, data):
        time.sleep(0.2)
        self.n += 1
        fid = 200 + self.n
        self.files[fid] = bytes(data)
        self.uploaded.append(data)
        return fid

    def update_structure_item(self, doc_id, sid, new_file_id, revision_comment=None):
        self.puts.append((doc_id, sid, new_file_id))
        self.structure_items[0]["document_file_id"] = str(new_file_id)
        self.document["change_date_time"] = f"2026-11-29T10:0{self.n}:00"
        return {"http_status": 204, "raw_body": ""}


def test_concurrent_writebacks_are_serialised(tmp_path):
    client, prov, baseline = _connected()
    slow = SlowStatefulClient(document=client.document, file_bytes=client.file_bytes,
                              structure_items=client.structure_items)
    slow.files = {prov["file_id"]: slow.file_bytes}
    service = DatevService(slow)
    results = [None, None]

    def run(i):
        results[i] = service.writeback(prov, baseline, b"edit%d" % i, backup_dir=str(tmp_path))
    threads = [threading.Thread(target=run, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    verdicts_seen = sorted(r["verdict"] for r in results)
    assert verdicts_seen.count("ok") == 1, results
    assert verdicts_seen[0] in ("conflict_changed", "file_changed", "conflict_content")
    assert len(slow.puts) == 1 and len(slow.uploaded) == 1
    assert len(list(tmp_path.glob("datev_backup_*.pdf"))) == 1


def test_sequential_writebacks_each_back_up_the_overwritten_state(tmp_path):
    client, prov, baseline = _connected()
    slow = SlowStatefulClient(document=client.document, file_bytes=client.file_bytes,
                              structure_items=client.structure_items)
    slow.files = {prov["file_id"]: slow.file_bytes}
    service = DatevService(slow)
    first = service.writeback(prov, baseline, b"one", backup_dir=str(tmp_path))
    assert first["ok"]
    base2 = {"open_change_dt": first["new_change_dt"], "opened_sha256": first["new_sha256"]}
    second = service.writeback(first["provenance"], base2, b"two", backup_dir=str(tmp_path))
    assert second["ok"]
    backups = sorted(p.read_bytes() for p in tmp_path.glob("datev_backup_*.pdf"))
    assert backups == sorted([client.file_bytes, b"one"])


def test_lock_registry_does_not_leak_and_is_per_document():
    assert not _DOC_LOCKS
    with _doc_lock("A"):
        assert len(_DOC_LOCKS) == 1
        with _doc_lock("b"):                     # another document is not blocked
            assert len(_DOC_LOCKS) == 2
    assert not _DOC_LOCKS
    with pytest.raises(RuntimeError):
        with _doc_lock("A"):
            raise RuntimeError
    assert not _DOC_LOCKS
    for i in range(50):
        client, prov, baseline = _connected()
        DatevService(client).writeback(prov, baseline, b"x")
    assert not _DOC_LOCKS


# --- 2. chunked capped read -------------------------------------------------------------------------------
class _Stream:
    def __init__(self, data):
        self.data, self.pos = data, 0
        self.asked = []

    def read(self, n=-1):
        self.asked.append(n)
        scratch = bytearray(n)           # like http.client: read(amt) allocates amt up front
        del scratch[len(self.data) - self.pos:]
        chunk = self.data[self.pos:self.pos + n]
        self.pos += len(chunk)
        return chunk


def test_read_capped_small_body_allocates_little():
    tracemalloc.start()
    try:
        assert _read_capped(_Stream(b"ok"), 256 * 1024 * 1024) == b"ok"
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 1024 * 1024


def test_read_capped_chunks_and_limit():
    s = _Stream(b"x" * 200_000)
    assert _read_capped(s, 300_000) == b"x" * 200_000
    assert max(s.asked) <= 64 * 1024
    assert _read_capped(_Stream(b"x" * 10), 10) == b"x" * 10
    with pytest.raises(transport.DatevResponseTooLarge):
        _read_capped(_Stream(b"x" * 11), 10)
    with pytest.raises(transport.DatevResponseTooLarge):
        _read_capped(_Stream(b"x" * 500_000), 100_000)


# --- 3. link directory ------------------------------------------------------------------------------------
def test_trailing_separator_does_not_hide_a_symlink(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unsupported")
    for variant in (str(link), str(link) + os.sep, str(link) + os.sep * 2):
        with pytest.raises(OSError):
            _refuse_link_dir(variant)
    _refuse_link_dir(str(real) + os.sep)          # a real directory with a trailing separator passes
    _refuse_link_dir(str(tmp_path / "missing") + os.sep)
    _refuse_link_dir(os.sep)                      # a bare root is not mangled


def _fake_stat(mode=stat.S_IFDIR, attrs=0, tag=None):
    d = {"st_mode": mode, "st_file_attributes": attrs}
    if tag is not None:
        d["st_reparse_tag"] = tag
    return SimpleNamespace(**d)


def test_link_decision_on_reparse_tags():
    REPARSE = 0x400
    assert not _is_link_stat(_fake_stat())
    assert _is_link_stat(_fake_stat(mode=stat.S_IFLNK))
    assert _is_link_stat(_fake_stat(attrs=REPARSE, tag=0xA000000C))        # symlink
    assert _is_link_stat(_fake_stat(attrs=REPARSE, tag=0xA0000003))        # junction / mount point
    assert not _is_link_stat(_fake_stat(attrs=REPARSE, tag=0x9000701A))    # OneDrive / cloud placeholder
    assert not _is_link_stat(_fake_stat(attrs=REPARSE, tag=0x80000017))    # WOF / dedup style tag
    assert _is_link_stat(_fake_stat(attrs=REPARSE))                        # unreadable tag: fail closed
    assert not _is_link_stat(_fake_stat(attrs=0x10, tag=0xA000000C))       # tag without the reparse attribute


# --- 4. Location recovery ---------------------------------------------------------------------------------
def _created(loc):
    return DatevConnectClient(CFG, lambda *a: HttpResponse(201, {"location": loc}, b"")).create_document({})


@pytest.mark.parametrize("loc", ["https://h/a b/documents/" + G2, "/documents/" + G2 + " ",
                                 " /documents/" + G2, "https://h/documents/ " + G2])
def test_location_with_space_still_yields_the_id_but_is_not_returned(loc):
    res = _created(loc)
    assert res["id"] == G2 and "location" not in res


@pytest.mark.parametrize("loc", ["https://h/x\x00/" + G2, "/d\n/" + G2, "/documents/" + G2 + "\r",
                                 "/" + "a" * 2050 + "/" + G2, "/documents/ " + G2])
def test_control_or_oversize_location_still_refused(loc):
    res = _created(loc)
    assert "id" not in res and "location" not in res


# --- 5. clean_text ----------------------------------------------------------------------------------------
def test_clean_text_newlines_become_one_space():
    assert clean_text("a\nb") == "a b"
    assert clean_text("a\rb") == "a b"
    assert clean_text("a\r\nb") == "a b"
    assert clean_text("a\n\nb") == "a  b"
    assert clean_text("a\x1b[0m\x00b\x85 ") == "a\\x1b[0m\\x00b\\x85\\u2028"
    assert clean_text("Müller 日本語 😀") == "Müller 日本語 😀"


# --- 6. Accept-Encoding: identity -------------------------------------------------------------------------
def _args(headers):
    return build_curl_args("GET", "https://h/x", headers, False, "out", curl="curl")


def test_raw_download_sends_identity_encoding_in_curl():
    args = _args({"Accept": "application/octet-stream"})
    assert "--compressed" not in args
    assert "Accept-Encoding: identity" in args[[i for i, a in enumerate(args) if a == "-H" and args[i + 1] == "Accept-Encoding: identity"][0] + 1]
    assert "Accept-Encoding: identity" not in _args({"Accept": "application/json"})
    assert "--compressed" in _args({"Accept": "application/json"})
    own = _args({"Accept": "application/octet-stream", "accept-encoding": "gzip"})
    assert "Accept-Encoding: identity" not in own and "accept-encoding: gzip" in own


def test_raw_download_sends_identity_encoding_in_urllib(monkeypatch):
    seen = []

    class Resp:
        status = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            return b""

    class Opener:
        def open(self, req, timeout=None):
            seen.append(dict(req.header_items()))
            return Resp()
    monkeypatch.setattr(transport.urllib.request, "build_opener", lambda *a, **k: Opener())
    t = make_urllib_transport()
    t("GET", "https://h/x", {"Accept": "application/octet-stream"}, None)
    t("GET", "https://h/x", {"Accept": "application/json"}, None)
    assert seen[0].get("Accept-encoding") == "identity"
    assert "Accept-encoding" not in seen[1]


# --- 7. public API ------------------------------------------------------------------------------------------
def test_service_and_verdict_constants_are_public():
    assert datev.DatevService is DatevService and "DatevService" in datev.__all__
    assert datev.verdicts is verdicts
    for name in datev.__all__:
        assert hasattr(datev, name), name
    assert verdicts.ERROR == "error" and verdicts.BACKUP_FAILED == "backup_failed"
    assert verdicts.NO_STRUCTURE_ITEM == "no_structure_item" and verdicts.FILE_CHANGED == "file_changed"
    assert verdicts.MAYBE_WRITTEN == "maybe_written" and verdicts.OK == "ok"
    assert datev.VERDICT_MAYBE_WRITTEN == "maybe_written" and datev.VERDICT_LOCKED == "locked"


def test_all_verdict_literals_in_inapp_are_constants_and_known():
    src = (Path(datev.__file__).parent / "inapp.py").read_text(encoding="utf-8")
    assert not re.findall(r'"verdict": "', src)
    assert verdicts.ALL_VERDICTS == {"ok", "declined", "locked", "checked_out_self", "conflict_changed",
                                     "conflict_content", "error", "backup_failed", "no_structure_item",
                                     "file_changed", "maybe_written", "busy"}


# --- 8. README example ----------------------------------------------------------------------------------------
def test_readme_happy_path_example_runs():
    readme = (Path(datev.__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    m = re.search(r"<!-- example:happy-path -->\s*```python\n(.*?)```", readme, re.S)
    assert m, "README example marker missing"
    ns = {"__name__": "readme_example"}
    exec(compile(m.group(1), "README.md", "exec"), ns)
    assert ns["result"]["ok"] and ns["filed"]["ok"]


# --- 9. typing ----------------------------------------------------------------------------------------------
def test_py_typed_shipped_and_methods_annotated():
    pkg = Path(datev.__file__).parent
    assert (pkg / "py.typed").is_file()
    assert "py.typed" in (pkg.parent / "pyproject.toml").read_text(encoding="utf-8")
    for name in ("connect", "status", "capture_provenance", "writeback", "resolve_client", "list_clients",
                 "list_placements", "file_document"):
        ann = getattr(DatevService, name).__annotations__
        assert "return" in ann, name
