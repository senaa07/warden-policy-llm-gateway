import base64
import os
import time

import jwt
import pytest
from warden_tools.creds import CredentialError, mint, private_key, verify

USER = "priya@acme.test"


def test_round_trip() -> None:
    assert verify(mint(USER, "mail"), "mail") == USER


def test_expired_fails() -> None:
    with pytest.raises(CredentialError):
        verify(mint(USER, "mail", ttl_s=-10), "mail")


def test_wrong_scope_fails() -> None:
    with pytest.raises(CredentialError):
        verify(mint(USER, "mail"), "banking")


def test_tampered_signature_fails() -> None:
    head, body, sig = mint(USER, "mail").split(".")
    raw = bytearray(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))
    raw[0] ^= 1
    bad = base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()
    with pytest.raises(CredentialError):
        verify(f"{head}.{body}.{bad}", "mail")


def test_missing_jti_fails() -> None:
    claims = {"sub": USER, "scope": "mail", "exp": int(time.time()) + 30}
    token = jwt.encode(claims, private_key(os.environ["TOOLS_DEV_SIGNING_KEY"]), algorithm="EdDSA")
    with pytest.raises(CredentialError):
        verify(token, "mail")


def test_garbage_fails() -> None:
    with pytest.raises(CredentialError):
        verify("not-a-token", "mail")


def test_env_example_dev_pair_round_trips() -> None:
    from pathlib import Path

    env = {}
    for line in (Path(__file__).parents[2] / "env.example").read_text().splitlines():
        k, sep, v = line.partition("=")
        if sep and not k.startswith("#"):
            env[k] = v
    token = mint(USER, "mail", key=env["TOOLS_DEV_SIGNING_KEY"])
    assert verify(token, "mail", key=env["TOOLS_VERIFY_KEY"]) == USER


def test_verify_area_accepts_server_or_tool_scope_only() -> None:
    from warden_tools.creds import verify_area

    assert verify_area(mint(USER, "mail"), "mail") == USER
    assert verify_area(mint(USER, "mail.send_email"), "mail") == USER
    for bad in ("banking.schedule_transfer", "mailx", "banking"):
        with pytest.raises(CredentialError):
            verify_area(mint(USER, bad), "mail")
