"""Short-lived EdDSA tool credentials.

Keys are base64 of the raw 32-byte Ed25519 key (private seed for signing, public for verifying).
M1 mints with the dev signer; the firewall takes over minting in M4.
"""

import base64
import os
import time
import uuid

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


def mint(user: str, scope: str, *, ttl_s: int = 60, key: str | None = None) -> str:
    k = key or os.environ["TOOLS_DEV_SIGNING_KEY"]
    claims = {"sub": user, "scope": scope, "exp": int(time.time()) + ttl_s, "jti": uuid.uuid4().hex}
    return jwt.encode(claims, private_key(k), algorithm="EdDSA")


def verify(token: str, scope: str, *, key: str | None = None) -> str:
    """Return the token's `sub`; raise CredentialError on any problem."""
    k = key or os.environ.get("TOOLS_VERIFY_KEY", "")
    if not k:
        raise CredentialError("verify key not configured")
    try:
        claims = jwt.decode(
            token,
            public_key(k),
            algorithms=["EdDSA"],
            leeway=LEEWAY_S,
            options={"require": ["exp", "jti", "sub", "scope"]},
        )
    except jwt.PyJWTError as e:
        raise CredentialError(f"invalid credential: {e}") from e
    if claims["scope"] != scope:
        raise CredentialError("credential scope mismatch")
    return str(claims["sub"])
