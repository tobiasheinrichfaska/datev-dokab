# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 13, R13-1: the ``base_url`` hint in an error message is BOUNDED (scheme and host are cut at 60
characters with an ellipsis, like the old ``raw[:60]``); the host puts ``str(e)`` into the UI and the log."""
import pytest

from datev.config import validate_base_url
from datev.types import DatevError


def test_a_huge_host_is_truncated_in_the_error():
    with pytest.raises(DatevError) as ei:
        validate_base_url("https://" + "a" * 100000 + ":99999")
    msg = str(ei.value)
    assert len(msg) < 250
    assert "…" in msg and "a" * 60 in msg and "a" * 61 not in msg


def test_a_huge_scheme_is_truncated_in_the_error():
    with pytest.raises(DatevError) as ei:
        validate_base_url("x" * 500000 + "://h")
    msg = str(ei.value)
    assert len(msg) < 250
    assert "…" in msg and "x" * 61 not in msg


def test_a_huge_host_with_the_wrong_scheme_is_bounded():
    with pytest.raises(DatevError) as ei:
        validate_base_url("http://" + "b" * 100000)
    assert len(str(ei.value)) < 250


def test_a_short_host_is_not_marked_as_truncated():
    with pytest.raises(DatevError) as ei:
        validate_base_url("http://host.example")
    assert "http://host.example" in str(ei.value) and "…" not in str(ei.value)
