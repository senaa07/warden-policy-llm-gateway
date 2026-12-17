import argon2
from argon2 import Type
from warden_api.web.passwords import DUMMY_HASH, MIN_PASSWORD_LEN, hash_password, verify_password


def test_hash_params() -> None:
    h = hash_password("x" * 12)
    p = argon2.extract_parameters(h)
    assert p.type == Type.ID
    assert p.memory_cost >= 65536
    assert p.time_cost >= 3
    assert verify_password(h, "x" * 12) is True
    assert verify_password(h, "y" * 12) is False
    assert verify_password("not-a-hash", "x" * 12) is False
    assert verify_password("", "x") is False


def test_dummy_hash_is_valid_and_min_len() -> None:
    assert argon2.extract_parameters(DUMMY_HASH).type == Type.ID
    assert verify_password(DUMMY_HASH, "x" * 12) is False
    assert MIN_PASSWORD_LEN == 12
