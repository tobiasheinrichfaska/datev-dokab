# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit round 6 (R6-8a, R6-8c, R6-8d): the password is not in repr()/str(), dot segments are not
accepted as path ids, a malformed client list is skipped instead of raising AttributeError."""
import dataclasses
import json

import pytest

from datev.client import DatevConnectClient
from datev.endpoints import ENDPOINTS, build_url
from datev.types import DatevConfig, DatevError, HttpResponse

BASE = "https://h:1/datev/api/dms/v2"


def test_config_repr_and_str_do_not_show_the_password():
    cfg = DatevConfig(base_url=BASE, username="u@d.local", password="S3cret!pw")
    for text in (repr(cfg), str(cfg), f"{cfg}", f"{cfg!r}", str(dataclasses.asdict(cfg).keys())):
        assert "S3cret" not in text
    assert "u@d.local" in repr(cfg) and "base_url" in repr(cfg)
    assert cfg.password == "S3cret!pw"                       # still usable


def test_config_equality_and_defaults_unchanged():
    assert DatevConfig(base_url=BASE) == DatevConfig(base_url=BASE, password=None)
    assert DatevConfig(base_url=BASE, password="a") != DatevConfig(base_url=BASE, password="b")


@pytest.mark.parametrize("bad", [".", ".."])
def test_build_url_rejects_dot_segments(bad):
    with pytest.raises(ValueError):
        build_url(BASE, ENDPOINTS["document"][1], {"id": bad})


@pytest.mark.parametrize("ok", ["...", "a.b", "../x", "%2e%2e", ".x", "x.", "0a0a0a01-0000-4000-8000-000000000001", 12345])
def test_build_url_still_encodes_other_values(ok):
    url = build_url(BASE, ENDPOINTS["document"][1], {"id": ok})
    tail = url[len(BASE + "/documents/"):]
    assert "/" not in tail and ".." not in tail.split("/") and tail not in (".", "..")


def test_delete_document_of_a_dot_id_never_reaches_the_transport():
    calls = []
    c = DatevConnectClient(DatevConfig(base_url=BASE), lambda *a: calls.append(a))
    with pytest.raises(ValueError):
        c.delete_document("..")
    assert calls == []


def _client(rows):
    body = json.dumps(rows).encode()
    return DatevConnectClient(DatevConfig(base_url=BASE),
                              lambda m, u, h, b=None: HttpResponse(200, {}, body))


@pytest.mark.parametrize("rows", [
    ["x", 1, None, ["list"], {"id": "0c0c0c0c-0000-4000-8000-0000000000a1", "number": "10001", "name": "Alpha"}],
    {"clients": ["x", {"id": "0c0c0c0c-0000-4000-8000-0000000000a1", "number": "10001", "name": "Alpha"}]},
])
def test_resolve_client_guid_skips_malformed_rows(rows):
    assert _client(rows).resolve_client_guid("10001")["guid"] == "0c0c0c0c-0000-4000-8000-0000000000a1"


@pytest.mark.parametrize("rows", [["x"], {"a": 1}, [None], [[]], "abc", 5, {"clients": "oops"}, []])
def test_resolve_client_guid_malformed_list_is_a_datev_error_not_attribute_error(rows):
    with pytest.raises(DatevError):
        _client(rows).resolve_client_guid("10001")
