"""Round 20 fixes."""
import pytest

from datev import transport
from datev.inapp import DatevService, checkout_label, is_my_checkout, sha256
from datev.types import DatevError

from test_datev_inapp import FakeClient, GUID, _connected


# 1. checkout identified by fields only (no checked_out flag)
@pytest.mark.parametrize("flag", [None, False, "absent"])
def test_1_fields_only_label_and_ownership(flag):
    doc = {"checkout_computer": "WTS (USER1)", "checkout_user": {"name": "Anna", "id": "u1"}}
    if flag != "absent":
        doc["checked_out"] = flag
    assert checkout_label(doc) == "Anna (WTS (USER1))"
    assert is_my_checkout(doc, my_machine="X", my_user="user1") is True
    assert is_my_checkout(doc, my_machine="X", my_user="bob") is False
    assert checkout_label({"checked_out": False}) is None


@pytest.mark.parametrize("flag", [None, False, "absent"])
def test_1_writeback_self_and_other(monkeypatch, flag):
    monkeypatch.setenv("USERNAME", "user1")
    for computer, verdict in (("WTS (USER1)", "checked_out_self"), ("WTS (BOB)", "locked")):
        client, prov, baseline = _connected()
        doc = dict(client.document)
        doc.pop("checked_out", None)
        if flag != "absent":
            doc["checked_out"] = flag
        doc["checkout_computer"] = computer
        doc["checkout_user"] = {"name": "Who", "id": "zz"}
        client.document = doc
        res = DatevService(client).writeback(prov, baseline, b"x")
        assert res["ok"] is False and res["verdict"] == verdict
        if verdict == "locked":
            assert res["checkout_by"] == f"Who ({computer})"
        assert client.uploaded == [] and client.puts == []


# 2. comment validation
@pytest.mark.parametrize("bad", [5, b"x", ["a"], {"a": 1}, [[[[[]]]]]])
def test_2_comment_type(bad):
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"x", comment=bad)
    assert res["ok"] is False and res["verdict"] == "error"
    assert client.uploaded == [] and client.puts == []


def test_2_comment_deeply_nested():
    nested = []
    for _ in range(5000):
        nested = [nested]
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"x", comment=nested)
    assert res["verdict"] == "error" and client.uploaded == []


# 3. baseline bytes
@pytest.mark.parametrize("bad", [b"", None, "text", 5, bytearray(), ["a"]])
def test_3_capture_refuses_bad_opened_bytes(bad):
    client = FakeClient(document={"change_date_time": "t"})
    path = rf"C:\x\{GUID}\9085411"
    assert DatevService(client).capture_provenance(path, bad) == (None, None)


def test_3_capture_accepts_bytes_like():
    client = FakeClient(document={"change_date_time": "t"})
    path = rf"C:\x\{GUID}\9085411"
    prov, base = DatevService(client).capture_provenance(path, bytearray(b"abc"))
    assert prov and base["opened_sha256"] == sha256(b"abc")


def test_3_writeback_refuses_empty_remote():
    client, prov, baseline = _connected()
    client.file_bytes = b""
    baseline["opened_sha256"] = sha256(b"")
    res = DatevService(client).writeback(prov, baseline, b"x")
    assert res["ok"] is False and res["verdict"] == "error"
    assert client.uploaded == [] and client.puts == []


# 4. falsy backup_dir
@pytest.mark.parametrize("bad", [0, False, [], (), {}])
def test_4_falsy_backup_dir(bad):
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"x", backup_dir=bad)
    assert res["ok"] is False and res["verdict"] == "backup_failed"
    assert client.uploaded == [] and client.puts == []


@pytest.mark.parametrize("none", [None, ""])
def test_4_none_and_empty_mean_no_backup(none):
    client, prov, baseline = _connected()
    res = DatevService(client).writeback(prov, baseline, b"x", backup_dir=none)
    assert res["ok"] is True and res["backup_path"] is None


# 5. timeout=None
@pytest.mark.parametrize("bad", [None, "40", True, 0, -1, float("nan")])
def test_5_timeout_validated_at_construction(bad):
    with pytest.raises(DatevError):
        transport.make_curl_sso_transport(timeout=bad, curl="curl")
