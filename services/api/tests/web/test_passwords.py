import argon2
from argon2 import Type
from warden_api.web.passwords import hash_password, verify_password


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
