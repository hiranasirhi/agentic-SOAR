"""shared/ad.py: transport choice and the checks made before any password is sent."""
import ssl

import ldap3
import pytest

from shared import ad


@pytest.fixture
def ldap(monkeypatch):
    for name in ("AD_USE_SSL", "AD_ENCRYPTION", "AD_CA_CERT", "AD_TLS_HOSTNAME", "AD_USER_ATTRIBUTE",
                 "AD_USER", "AD_PASS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AD_SERVER", "ldap://dc.invalid:389")
    monkeypatch.setenv("AD_BIND_USER", "reader@lab.local")
    monkeypatch.setenv("AD_BIND_PASS", "test-only")
    calls = []
    monkeypatch.setattr(ldap3, "Connection", lambda server, **kw: calls.append((server, kw)) or "conn")
    return calls


def test_starttls_runs_before_the_bind(ldap, monkeypatch):
    monkeypatch.setenv("AD_ENCRYPTION", "StartTLS")
    ad.connect()
    server, kw = ldap[0]
    assert kw["auto_bind"] == ldap3.AUTO_BIND_TLS_BEFORE_BIND
    assert (server.ssl, server.port) == (False, 389)


@pytest.mark.parametrize("url,use_ssl,mode", [
    ("ldap://dc", "false", "none"), ("ldap://dc", "true", "ldaps"), ("ldaps://dc", "", "ldaps")])
def test_older_settings_keep_working(ldap, monkeypatch, url, use_ssl, mode):
    monkeypatch.setenv("AD_SERVER", url)
    monkeypatch.setenv("AD_USE_SSL", use_ssl)
    assert ad.encryption() == mode


def test_a_typo_never_becomes_plaintext(ldap, monkeypatch):
    monkeypatch.setenv("AD_ENCRYPTION", "startls")
    with pytest.raises(ad.ADConfigError):
        ad.connect()
    assert ldap == []


@pytest.mark.parametrize("password", ["", "change-me"])
def test_no_connection_without_a_real_password(ldap, monkeypatch, password):
    monkeypatch.setenv("AD_BIND_PASS", password)
    with pytest.raises(ad.ADConfigError):
        ad.connect()
    assert ldap == []


def test_certificate_is_verified_when_a_ca_is_given(ldap, monkeypatch, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    monkeypatch.setenv("AD_ENCRYPTION", "starttls")
    monkeypatch.setenv("AD_CA_CERT", str(ca))
    monkeypatch.setenv("AD_TLS_HOSTNAME", "ad01.lab.local")
    ad.connect()
    tls = ldap[0][0].tls
    assert tls.validate == ssl.CERT_REQUIRED and tls.valid_names == ["ad01.lab.local"]


def test_timeout_setting_overrides_the_caller(ldap, monkeypatch):
    monkeypatch.delenv("AD_TIMEOUT_SECONDS", raising=False)
    ad.connect(default_timeout=3)
    monkeypatch.setenv("AD_TIMEOUT_SECONDS", "12")
    ad.connect(default_timeout=3)
    assert [(s.connect_timeout, kw["receive_timeout"]) for s, kw in ldap] == [(3, 3), (12, 12)]


def test_user_names_are_escaped(ldap):
    assert ad.user_filter("a*)(b") == r"(sAMAccountName=a\2a\29\28b)"
