"""Round 18 infra fixes: curl max-time, -q first, DATEV_CONFIG_DIR, auth mode, host labels."""
import pytest

from datev import config
from datev.transport import _Refused, build_curl_args
from datev.types import DatevError


def _args(**kw):
    return build_curl_args("GET", "https://h/x", {}, False, "/o", curl="curl", **kw)


def test_q_is_first_argument():
    assert _args()[:2] == ["curl", "-q"]


def test_max_time_default_and_param():
    a = _args()
    assert a[a.index("--max-time") + 1] == "30"
    a = _args(max_time=12)
    assert a[a.index("--max-time") + 1] == "12"


@pytest.mark.parametrize("bad", [0, -1, None, "30", True])
def test_max_time_invalid_refused(bad):
    with pytest.raises(_Refused):
        _args(max_time=bad)


@pytest.mark.parametrize("timeout,expected", [(40, "30"), (100, "90"), (8, "6")])
def test_transport_derives_max_time(monkeypatch, timeout, expected):
    from datev import transport
    seen = {}
    real = transport.build_curl_args

    def spy(*a, **k):
        seen.update(k)
        raise transport.DatevNotSent("stop")
    monkeypatch.setattr(transport, "build_curl_args", spy)
    t = transport.make_curl_sso_transport(timeout=timeout, curl="curl")
    with pytest.raises(transport.DatevNotSent):
        t("GET", "https://h/x", {})
    assert f"{seen['max_time']:g}" == expected
    assert seen["max_time"] < timeout
    assert real is not spy


def test_config_dir_missing_raises(monkeypatch, tmp_path):
    monkeypatch.setenv("DATEV_CONFIG_DIR", str(tmp_path / "nope"))
    with pytest.raises(DatevError):
        config.basis_dir()
    with pytest.raises(DatevError):
        config.load_config()


def test_config_dir_existing_and_empty(monkeypatch, tmp_path):
    monkeypatch.setenv("DATEV_CONFIG_DIR", str(tmp_path))
    assert config.basis_dir() == tmp_path
    monkeypatch.setenv("DATEV_CONFIG_DIR", "")
    assert config.basis_dir().name != ""   # unset semantics: package root


def test_auth_strip_and_unknown():
    assert config.resolve_auth_mode({"auth": " Basic "}) == "basic"
    assert config.resolve_auth_mode({"auth": " SSO\t"}) == "sso"
    assert config.resolve_auth_mode({"user": "u"}) == "basic"
    assert config.resolve_auth_mode({"auth": "   "}) == "sso"
    for bad in ("kerberos", "ssoo", "negotiate"):
        with pytest.raises(DatevError):
            config.resolve_auth_mode({"auth": bad, "user": "u"})


@pytest.mark.parametrize("url", ["https://ｈost.example", "https://host².example",
                                 "https://host-.example", "https://a.host-.example"])
def test_host_labels_refused(url):
    with pytest.raises(DatevError):
        config.validate_base_url(url)


def test_host_labels_valid():
    assert config.validate_base_url("https://my-host.example:58452") == "https://my-host.example:58452"
