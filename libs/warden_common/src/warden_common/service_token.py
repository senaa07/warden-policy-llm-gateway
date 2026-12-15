"""HS256 service tokens, interoperable with firewall/internal/auth (Go).

iss == sub == caller, aud == callee, exp = iat + 60 s, verify leeway 5 s.
"""

from datetime import UTC, datetime, timedelta

import jwt

from warden_common.errors import Unauthenticated

TOKEN_TTL = timedelta(seconds=60)
LEEWAY = timedelta(seconds=5)


def mint(secret: str, caller: str, audience: str, now: datetime | None = None) -> str:
    if not secret:
        raise ValueError("service secret is empty")
    now = now or datetime.now(UTC)
    claims = {
        "iss": caller,
        "sub": caller,
        "aud": [audience],  # Go emits aud as an array
        "exp": int((now + TOKEN_TTL).timestamp()),
        "iat": int(now.timestamp()),
    }
    return jwt.encode(claims, secret, algorithm="HS256", sort_headers=False)


def verify(token: str, secret: str, audience: str, now: datetime | None = None) -> str:
    """Return the caller name or raise Unauthenticated."""
    now = now or datetime.now(UTC)
    try:
        # PyJWT has no clock injection, so check exp ourselves; the library still
        # verifies signature, algorithm, audience and presence of exp.
        claims = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            audience=audience,
            options={"require": ["exp"], "verify_exp": False, "verify_iat": False},
        )
    except jwt.PyJWTError as e:
        raise Unauthenticated() from e
    if now.timestamp() >= claims["exp"] + LEEWAY.total_seconds():
        raise Unauthenticated()
    sub = claims.get("sub")
    if not sub or sub != claims.get("iss"):
        raise Unauthenticated()
    return str(sub)
