# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 6 (R6-4, R6-8e): the local write-back backup is written atomically (a failed refresh
never truncates the previous backup, no temp file is left behind) and an empty edit is refused."""
import os

import pytest

from datev import inapp
from datev.inapp import DatevService, _write_backup_atomic

from test_datev_inapp import GUID, _connected

OPENED = b"%PDF original opened bytes"


def _backup_name(tmp_path):
    return tmp_path / f"datev_backup_{GUID}_9085411.pdf"


def test_backup_replaces_an_existing_larger_file(tmp_path):
    old = _backup_name(tmp_path)
    old.write_bytes(b"x" * 10000)
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=str(tmp_path))
    assert res["ok"] and res["backup_path"] == str(old)
    assert old.read_bytes() == OPENED                       # replaced, not appended / left oversized
    assert sorted(os.listdir(tmp_path)) == [old.name]       # no temp file left


@pytest.mark.parametrize("where", ["fsync", "replace", "write"])
def test_failed_refresh_keeps_the_previous_backup_and_leaves_no_temp(tmp_path, monkeypatch, where):
    old = _backup_name(tmp_path)
    old.write_bytes(b"PREVIOUS GOOD BACKUP")

    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    if where == "fsync":
        monkeypatch.setattr(inapp.os, "fsync", boom)
    elif where == "replace":
        monkeypatch.setattr(inapp.os, "replace", boom)
    else:
        real_fdopen = os.fdopen

        class _Broken:
            def __init__(self, f):
                self._f = f

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self._f.close()

            def write(self, data):
                self._f.write(data[:4])
                raise OSError(28, "No space left on device")
        monkeypatch.setattr(inapp.os, "fdopen", lambda fd, mode: _Broken(real_fdopen(fd, mode)))
    client, prov, baseline = _connected()
    DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=str(tmp_path))
    assert old.read_bytes() == b"PREVIOUS GOOD BACKUP"
    assert sorted(os.listdir(tmp_path)) == [old.name]


def test_atomic_helper_writes_exact_bytes_and_cleans_up_on_error(tmp_path):
    target = tmp_path / "b.pdf"
    _write_backup_atomic(str(target), b"abc")
    assert target.read_bytes() == b"abc" and os.listdir(tmp_path) == ["b.pdf"]
    with pytest.raises(OSError):
        _write_backup_atomic(str(tmp_path / "missing-dir" / "b.pdf"), b"abc")
    assert target.read_bytes() == b"abc"


def test_nested_backup_dir_is_created(tmp_path):
    nested = tmp_path / "a" / "b" / "c"
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=str(nested))
    assert res["ok"] and os.path.isfile(res["backup_path"])
    assert os.path.dirname(res["backup_path"]) == str(nested)


def test_backup_filename_guid_part_is_capped_at_36_chars(tmp_path):
    client, prov, baseline = _connected()
    prov = dict(prov, doc_guid="ab" * 30)                   # 60 hex chars
    res = DatevService(client).writeback(prov, baseline, b"%PDF edited", backup_dir=str(tmp_path))
    name = os.path.basename(res["backup_path"])
    assert name == "datev_backup_" + "ab" * 18 + "_9085411.pdf"


@pytest.mark.parametrize("empty", [b"", None, bytearray()])
def test_empty_edit_is_refused_before_anything_is_touched(tmp_path, empty):
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, empty, backup_dir=str(tmp_path))
    assert res["ok"] is False and res["verdict"] == "error"
    assert client.uploaded == [] and client.puts == [] and os.listdir(tmp_path) == []
