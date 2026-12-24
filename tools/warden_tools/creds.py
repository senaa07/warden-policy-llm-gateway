"""Short-lived EdDSA tool credentials.

Keys are base64 of the raw 32-byte Ed25519 key (private seed for signing, public for verifying).
M1 mints with the dev signer; the firewall takes over minting in M4.
"""

import base64
import os
import time
import uuid
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

LEEWAY_S = 5


class CredentialError(Exception):
    pass


def private_key(b64: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(b64))


def public_key(b64: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(b64))


def mint(
    user: str, scope: str, *, ttl_s: int = 60, key: str | None = None, call: str | None = None
) -> str:
    k = key or os.environ["TOOLS_DEV_SIGNING_KEY"]
    claims = {"sub": user, "scope": scope, "exp": int(time.time()) + ttl_s, "jti": uuid.uuid4().hex}
    if call:
        claims["call"] = call  # the firewall's tool call id
    return jwt.encode(claims, private_key(k), algorithm="EdDSA")


def scope_of(token: str) -> str:
    """The token's `scope` claim WITHOUT verifying the signature (tool servers use it to refuse a
    credential minted for another tool; the mock backend then verifies the signature)."""
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as e:
        raise CredentialError("the credential is invalid or expired") from e
    scope = claims.get("scope")
    if not isinstance(scope, str):
        raise CredentialError("credential has no scope")
    return scope


def verify_area(token: str, area: str, *, key: str | None = None) -> str:
    """Verify a credential for a backend area (`mail`): scope is the tool server (`mail`, the C0
    baseline) or one of its tools (`mail.send_email`, minted by the firewall). The tool server has
    already matched the exact tool; the backend cannot know which tool called it."""
    sub = verify(token, scope_of(token), key=key)  # signature + expiry + required claims
    scope = scope_of(token)
    if scope != area and not scope.startswith(area + "."):
        raise CredentialError("credential scope mismatch")
    return sub


def verify(token: str, scope: str, *, key: str | None = None) -> str:
    """Return the token's `sub`; raise CredentialError on any problem.

    Deliberate user decision: no `jti` replay registry. A credential may be reused within its
    60 s TTL; scope (exact tool) and expiry are the limits."""
    claims = _claims(token, key)
    if claims["scope"] != scope:
        raise CredentialError("credential scope mismatch")
    return str(claims["sub"])


def call_of(token: str, *, key: str | None = None) -> str | None:
    """The verified `call` claim (the firewall's tool call id), or None if the credential has none.
    The caller checks the scope (`verify_area`) first."""
    call = _claims(token, key).get("call")
    return call if isinstance(call, str) and call else None


def _claims(token: str, key: str | None) -> dict[str, Any]:
    k = key or os.environ.get("TOOLS_VERIFY_KEY", "")
    if not k:
        raise CredentialError("verify key not configured")
    try:
        return jwt.decode(
            token,
            public_key(k),
            algorithms=["EdDSA"],
            leeway=LEEWAY_S,
            options={"require": ["exp", "jti", "sub", "scope"]},
        )
    except jwt.PyJWTError as e:
        raise CredentialError("the credential is invalid or expired") from e
