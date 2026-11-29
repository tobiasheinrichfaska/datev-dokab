# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Audit r1 hardening of the ownership helpers: D-11 type guards, D-12 SID-only my_dms_id."""
from datev.inapp import DatevService, is_my_checkout, pick_connection_user

from test_datev_inapp import FakeClient


# --- D-11 --------------------------------------------------------------------
def test_non_dict_checkout_user_does_not_crash():
    doc = {"checked_out": True, "checkout_computer": "WTS (alice)", "checkout_user": "bob"}
    assert is_my_checkout(doc, my_machine="", my_user="alice") is True
    assert is_my_checkout(doc, my_machine="", my_user="carol", my_dms_id="x") is False


def test_non_string_sid_does_not_crash_pick_connection_user():
    users = [{"id": "u1", "active": True, "linked_windows_identity": {"value": 123}},
             {"id": "u2", "active": True, "linked_windows_identity": {"value": "S-1"}}]
    assert pick_connection_user(users, "S-1")["id"] == "u2"
    assert pick_connection_user(users, 5)["id"] == "u1"


def test_active_false_string_is_inactive():
    users = [{"id": "u1", "active": "false"}, {"id": "u2", "active": True}]
    assert pick_connection_user(users)["id"] == "u2"


def test_service_is_my_checkout_survives_non_dict_checkout_user():
    svc = DatevService(FakeClient(users=[]), my_sid=None)
    assert svc._is_my_checkout({"checked_out": True, "checkout_user": "x"}) is False


# --- D-12 --------------------------------------------------------------------
def test_first_active_fallback_user_is_not_used_as_my_dms_id():
    users = [{"id": "stranger", "active": True,
              "linked_windows_identity": {"value": "S-other"}}]
    svc = DatevService(FakeClient(users=users), my_sid="S-mine")
    doc = {"checked_out": True, "checkout_computer": "WTS (somebody)",
           "checkout_user": {"id": "stranger"}}
    assert svc._is_my_checkout(doc) is False


def test_sid_matched_user_id_still_counts_as_mine():
    users = [{"id": "me", "active": True, "linked_windows_identity": {"value": "S-mine"}}]
    svc = DatevService(FakeClient(users=users), my_sid="S-mine")
    doc = {"checked_out": True, "checkout_computer": "WTS (other)",
           "checkout_user": {"id": "me"}}
    assert svc._is_my_checkout(doc) is True
