"""Password hashing: argon2id, memory >= 64 MiB, time cost >= 3."""

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

MIN_PASSWORD_LEN = 12

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, type=Type.ID)


def hash_password(pw: str) -> str:
    return _hasher.hash(pw)


def verify_password(password_hash: str, pw: str) -> bool:
    """True only for a matching password; a wrong password or a malformed hash is False."""
    try:
        return _hasher.verify(password_hash, pw)
    except (VerificationError, InvalidHashError):
        return False


# Verified against when the user is unknown, so unknown user and wrong password cost the same.
# Hashed at import (one argon2 run); nobody knows a password that matches it.
DUMMY_HASH = hash_password("dummy-password-nobody-has")
