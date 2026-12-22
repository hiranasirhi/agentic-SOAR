"""
shared/ad.py

The one way PROTEGO connects to Samba AD (enricher, response, verification).

AD_ENCRYPTION chooses the transport:
    starttls  ldap:// on 389, upgraded to TLS before the password is sent
    ldaps     TLS from the start, port 636
    none      plaintext; Samba normally refuses a simple bind this way
Empty: "ldaps" for an ldaps:// URL or AD_USE_SSL=true, otherwise "none".

The DC certificate is verified only when AD_CA_CERT is set. AD_TLS_HOSTNAME is
the name to expect in it when AD_SERVER is an IP address.

Check the setup from inside a container:
    docker compose exec enricher python -m shared.ad alice bob charlie
"""

import ssl
import sys

from shared.settings import env, env_bool, env_int

DISABLED_FLAG = 0x0002          # userAccountControl: ACCOUNTDISABLE
MODES = ("starttls", "ldaps", "none")


class ADConfigError(RuntimeError):
    """AD settings are missing or invalid; nothing was sent to the server."""


def server_url() -> str:
    return env("AD_SERVER", default="")


def base_dn() -> str:
    return env("AD_BASE_DN", default="dc=lab,dc=local")


def group_attribute() -> str:
    return env("AD_GROUP_ATTRIBUTE", default="memberOf")


def encryption() -> str:
    mode = env("AD_ENCRYPTION", default="").strip().lower()
    if not mode:
        ldaps = server_url().lower().startswith("ldaps://") or env_bool("AD_USE_SSL")
        return "ldaps" if ldaps else "none"
    if mode not in MODES:
        # never fall back to plaintext because of a typo
        raise ADConfigError(f"AD_ENCRYPTION must be one of {', '.join(MODES)}")
    return mode


def user_filter(username: str) -> str:
    from ldap3.utils.conv import escape_filter_chars
    attribute = env("AD_USER_ATTRIBUTE", default="sAMAccountName")
    return f"({attribute}={escape_filter_chars(username)})"


def connect(default_timeout: int = 10):
    """A bound ldap3 Connection. Raises when AD cannot be used.

    AD_TIMEOUT_SECONDS (else `default_timeout`) limits the TCP connect and each
    reply. A DC behind a relayed VPN can need several seconds.
    """
    timeout = env_int("AD_TIMEOUT_SECONDS", default=default_timeout)
    user = env("AD_BIND_USER", "AD_USER", default="")
    password = env("AD_BIND_PASS", "AD_PASS", default="")
    if not server_url():
        raise ADConfigError("AD_SERVER is not set")
    # An empty password can be accepted as an anonymous bind, and retrying a
    # placeholder can lock the account: refuse both before connecting.
    if not user or not password or password == "change-me":
        raise ADConfigError("AD_BIND_USER / AD_BIND_PASS are not set")
    mode = encryption()

    from ldap3 import AUTO_BIND_NO_TLS, AUTO_BIND_TLS_BEFORE_BIND, NONE, Connection, Server, Tls

    tls = None
    if mode != "none":
        ca = env("AD_CA_CERT", default="")
        hostname = env("AD_TLS_HOSTNAME", default="")
        tls = Tls(validate=ssl.CERT_REQUIRED if ca else ssl.CERT_NONE,
                  ca_certs_file=ca or None,
                  valid_names=[hostname] if hostname else None)
    server = Server(server_url(), use_ssl=mode == "ldaps", tls=tls, get_info=NONE,
                    connect_timeout=timeout)
    return Connection(server, user=user, password=password, receive_timeout=timeout,
                      auto_bind=AUTO_BIND_TLS_BEFORE_BIND if mode == "starttls" else AUTO_BIND_NO_TLS)


def main(usernames) -> int:
    """Read-only check: bind, then look up each user."""
    try:
        conn = connect()
    except Exception as e:
        print(f"[AD] FAILED {server_url() or '(no server)'}: {e}")
        return 1
    print(f"[AD] OK bound to {server_url()} encryption={encryption()} "
          f"certificate_verified={bool(env('AD_CA_CERT')) and encryption() != 'none'}")
    missing = 0
    group_attr = group_attribute()
    try:
        for name in usernames:
            conn.search(base_dn(), user_filter(name), attributes=["userAccountControl", group_attr])
            if not conn.entries:
                missing += 1
                print(f"[AD] {name}: NOT FOUND")
                continue
            attrs = conn.entries[0].entry_attributes_as_dict
            uac = int((attrs.get("userAccountControl") or [0])[0])
            groups = [str(dn).split(",")[0].split("=")[-1] for dn in attrs.get(group_attr) or []]
            print(f"[AD] {name}: {'disabled' if uac & DISABLED_FLAG else 'enabled'} groups={groups}")
    finally:
        conn.unbind()
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
