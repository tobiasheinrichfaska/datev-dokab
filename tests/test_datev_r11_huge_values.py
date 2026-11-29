# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Round 11 (R11-1): an invalid caller value is ALWAYS a ``DatevError``. ``str()`` of an int with more
than 4300 digits (and an object whose ``__str__`` raises) used to escape from the error message as a raw
``ValueError`` / arbitrary exception. Runs on 3.12 - 3.14 (the digit limit exists on all of them)."""
import pytest

from datev.client import _ascii_id
from datev.config import validate_base_url
from datev.inapp import _checked_date, _checked_int, build_create_payload
from datev.types import DatevError

GUID = "0a0a0a01-0000-4000-8000-000000000001"
HUGE = 10 ** 5000


class _Hostile:
    def __str__(self):
        raise RuntimeError("no str")


def _payload(**kw):
    base = dict(file_id=1, client_guid=GUID, description="d", user_guid=GUID)
    base.update(kw)
    return build_create_payload(**base)


BAD = [pytest.param(HUGE, id="huge"), pytest.param(-HUGE, id="neg-huge"),
       pytest.param(_Hostile(), id="hostile")]


@pytest.mark.parametrize("bad", BAD)
@pytest.mark.parametrize("field", ["file_id", "domain_id", "folder_id", "register_id", "fiscal_year",
                                   "fiscal_month", "description", "structure_name", "client_guid",
                                   "user_guid", "created", "receipt_date"])
def test_a_huge_or_hostile_value_in_any_create_field_is_a_datev_error(field, bad):
    with pytest.raises(DatevError):
        _payload(**{field: bad})


@pytest.mark.parametrize("bad", BAD[::2])
def test_helpers_raise_datev_error(bad):
    with pytest.raises(DatevError):
        _ascii_id(bad, "x")
    with pytest.raises(DatevError):
        _ascii_id(bad, "x", label="Feld")
    with pytest.raises(DatevError):
        _checked_int(bad, "Jahr", 1, 9999)
    with pytest.raises(DatevError):
        _checked_date(bad)
    with pytest.raises(DatevError):
        validate_base_url(bad)


def test_shown_keeps_the_normal_text_and_never_raises():
    from datev.types import shown
    assert shown("abc") == "'abc'"
    assert shown("x" * 100) == repr("x" * 40)
    assert shown("x" * 100, 60) == repr("x" * 60)
    assert shown(12345) == "'12345'"
    assert "5000" not in shown(HUGE) and "bits" in shown(HUGE)
    assert "_Hostile" in shown(_Hostile())
