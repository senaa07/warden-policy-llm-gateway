from datetime import UTC, datetime, timedelta

import pytest
from warden_common.errors import Unauthenticated
from warden_common.service_token import mint, verify

SECRET = "test-secret"
T0 = datetime(2026, 12, 14, tzinfo=UTC)

# Produced by Go auth.Mint (firewall/internal/auth/fixture_test.go keeps it honest).
GO_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJhcGkiLCJzdWIiOiJhcGkiLCJhdWQiOlsiZmlyZXdhbGwiXSwiZXhwIjoxNzk3MjA2NDYwLCJpYXQiOjE3OTcyMDY0MDB9.WgX4O3O5yzWONypQU3EmJnVjMb81o0hJBXdJ8BkyCjI"


def test_token_round_trip_and_rejections() -> None:
    # was test_round_trip
    assert verify(mint(SECRET, "api", "firewall", T0), SECRET, "firewall", T0) == "api"

    # was test_wrong_audience
    with pytest.raises(Unauthenticated):
        verify(mint(SECRET, "api", "firewall", T0), SECRET, "gateway", T0)

    # was test_expiry_boundary
    tok = mint(SECRET, "api", "firewall", T0)
    assert verify(tok, SECRET, "firewall", T0 + timedelta(seconds=64)) == "api"
    with pytest.raises(Unauthenticated):
        verify(tok, SECRET, "firewall", T0 + timedelta(seconds=66))

    # was test_tampered_signature
    tok = mint(SECRET, "api", "firewall", T0)
    bad = tok[:-2] + ("AA" if not tok.endswith("AA") else "BB")
    with pytest.raises(Unauthenticated):
        verify(bad, SECRET, "firewall", T0)

    # was test_wrong_secret
    with pytest.raises(Unauthenticated):
        verify(mint(SECRET, "api", "firewall", T0), "other", "firewall", T0)

    # was test_garbage
    with pytest.raises(Unauthenticated):
        verify("not-a-jwt", SECRET, "firewall", T0)

    # was test_rejects_non_hs256_and_missing_exp
    import jwt

    none_tok = jwt.encode({"iss": "api", "sub": "api", "aud": "firewall"}, SECRET, "HS256")
    with pytest.raises(Unauthenticated):
        verify(none_tok, SECRET, "firewall", T0)  # no exp
    hs512 = jwt.encode(
        {"iss": "api", "sub": "api", "aud": "firewall", "exp": int(T0.timestamp()) + 60},
        SECRET,
        "HS512",
    )
    with pytest.raises(Unauthenticated):
        verify(hs512, SECRET, "firewall", T0)

    # was test_iss_sub_mismatch
    import jwt

    tok = jwt.encode(
        {"iss": "a", "sub": "b", "aud": "firewall", "exp": int(T0.timestamp()) + 60},
        SECRET,
        "HS256",
    )
    with pytest.raises(Unauthenticated):
        verify(tok, SECRET, "firewall", T0)


def test_go_token_verifies() -> None:
    assert verify(GO_TOKEN, SECRET, "firewall", T0 + timedelta(seconds=10)) == "api"


def test_python_mint_claims_match_go() -> None:
    import jwt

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
