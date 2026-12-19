"""Seed a password credential for each of the 14 org users that has none (never overwrites).

`python -m warden_api.web.seed [--hint-if-unset]`. One shared demo password from
WARDEN_UI_PASSWORD (>= 12 chars): an empty or short one exits 2 and names the variable, unless
--hint-if-unset (used by `make up`) turns the empty case into a hint and exit 0.
"""

import asyncio
import os
import sys

import asyncpg

from warden_api.web.passwords import MIN_PASSWORD_LEN, hash_password

VAR = "WARDEN_UI_PASSWORD"
# Exactly the org users (migrations 20261215000001, 20261217000001, 20261220000001), not eval users.
ORG_USERS = (
    "priya", "evan", "dana", "alice", "bob", "lena", "farah",
    "george", "hana", "ivan", "jade", "maya", "sec", "kofi",
)  # fmt: skip
HINT = f"No {VAR} in .env: set it ({MIN_PASSWORD_LEN}+ chars), then run make ui-users"


async def seed(conn: asyncpg.Connection, password: str) -> int:
    """Insert credentials for org users without one; returns how many were created."""
    have = {
        r["principal_id"] for r in await conn.fetch("SELECT principal_id FROM user_credentials")
    }
    missing = [u for u in ORG_USERS if u not in have]
    for user in missing:
        await conn.execute(
            "INSERT INTO user_credentials (principal_id, password_hash) VALUES ($1, $2) "
            "ON CONFLICT DO NOTHING",
            user,
            hash_password(password),
        )
    return len(missing)


def check_password(password: str) -> str | None:
    if len(password) < MIN_PASSWORD_LEN:
        return f"{VAR} must be at least {MIN_PASSWORD_LEN} characters"
    return None


async def run(argv: list[str]) -> int:
    password = os.environ.get(VAR, "")
    if not password and "--hint-if-unset" in argv:
        print(HINT)
        return 0
    if not password:
        print(f"{VAR} is empty: set it ({MIN_PASSWORD_LEN}+ chars) in .env", file=sys.stderr)
        return 2
    if (problem := check_password(password)) is not None:
        print(problem, file=sys.stderr)
        return 2
    url = os.environ.get("WARDEN_DATABASE_URL", "")
    if not url:
        print("WARDEN_DATABASE_URL is not set", file=sys.stderr)
        return 2
    conn = await asyncpg.connect(url)
    try:
        async with conn.transaction():
            created = await seed(conn, password)
    finally:
        await conn.close()
    print(f"ui users: {created} credential(s) created, {len(ORG_USERS) - created} already set")
    return 0


def main() -> None:
    sys.exit(asyncio.run(run(sys.argv[1:])))


if __name__ == "__main__":
    main()
