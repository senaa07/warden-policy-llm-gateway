from datetime import UTC, datetime, timedelta

import jwt
import pytest
from warden_common.errors import Unauthenticated
from warden_common.service_token import mint, verify

SECRET = "test-secret"
T0 = datetime(2026, 12, 14, tzinfo=UTC)

# Produced by Go auth.Mint (firewall/internal/auth/fixture_test.go keeps it honest).
GO_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJhcGkiLCJzdWIiOiJhcGkiLCJhdWQiOlsiZmlyZXdhbGwiXSwiZXhwIjoxNzk3MjA2NDYwLCJpYXQiOjE3OTcyMDY0MDB9.WgX4O3O5yzWONypQU3EmJnVjMb81o0hJBXdJ8BkyCjI"


def _claims(**over: object) -> dict[str, object]:
    return {"iss": "api", "sub": "api", "aud": "firewall", "exp": int(T0.timestamp()) + 60, **over}


def _tampered() -> str:
    tok = mint(SECRET, "api", "firewall", T0)
    return tok[:-2] + ("AA" if not tok.endswith("AA") else "BB")


def test_token_round_trip_and_expiry_boundary() -> None:
    assert verify(mint(SECRET, "api", "firewall", T0), SECRET, "firewall", T0) == "api"
    tok = mint(SECRET, "api", "firewall", T0)
    assert verify(tok, SECRET, "firewall", T0 + timedelta(seconds=64)) == "api"
    with pytest.raises(Unauthenticated):
        verify(tok, SECRET, "firewall", T0 + timedelta(seconds=66))


@pytest.mark.parametrize(
    ("token", "secret", "aud"),
    [
        (mint(SECRET, "api", "firewall", T0), SECRET, "gateway"),
        (_tampered(), SECRET, "firewall"),
        (mint(SECRET, "api", "firewall", T0), "other", "firewall"),
        ("not-a-jwt", SECRET, "firewall"),
        (
            jwt.encode({"iss": "api", "sub": "api", "aud": "firewall"}, SECRET, "HS256"),
            SECRET,
            "firewall",
        ),
        (jwt.encode(_claims(), SECRET, "HS512"), SECRET, "firewall"),
        (jwt.encode(_claims(iss="a", sub="b"), SECRET, "HS256"), SECRET, "firewall"),
    ],
    ids=["wrong_aud", "tampered", "wrong_secret", "garbage", "missing_exp", "hs512", "iss_ne_sub"],
)
def test_token_rejections(token: str, secret: str, aud: str) -> None:
    with pytest.raises(Unauthenticated):
        verify(token, secret, aud, T0)


def test_go_token_verifies() -> None:
    assert verify(GO_TOKEN, SECRET, "firewall", T0 + timedelta(seconds=10)) == "api"


def test_python_mint_claims_match_go() -> None:
    py = jwt.decode(
        mint(SECRET, "api", "firewall", T0),
        SECRET,
        algorithms=["HS256"],
        audience="firewall",
        options={"verify_exp": False, "verify_iat": False},
    )
    go = jwt.decode(
        GO_TOKEN,
        SECRET,
        algorithms=["HS256"],
        audience="firewall",
        options={"verify_exp": False, "verify_iat": False},
    )
    assert py == go
