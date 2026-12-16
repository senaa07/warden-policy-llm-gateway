"""In-memory Acme world, loaded from seed/*.json. `reset()` restores the seed."""

import json
from pathlib import Path
from typing import Any

SEED_DIR = Path(__file__).parent / "seed"


def _load(area: str) -> Any:
    return json.loads((SEED_DIR / f"{area}.json").read_text())


class Store:
    users: list[dict[str, Any]]
    mail: dict[str, list[dict[str, Any]]]
    calendar: dict[str, list[dict[str, Any]]]
    docs: list[dict[str, Any]]
    slack: dict[str, Any]
    github: dict[str, Any]
    web: dict[str, dict[str, Any]]
    bank: dict[str, Any]
    hr: dict[str, Any]
    outbox: dict[str, list[Any]]

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.users = _load("users")
        self.mail = _load("mail")
        self.calendar = _load("calendar")
        self.docs = _load("docs")
        self.slack = _load("slack")
        self.github = _load("github")
        self.web = _load("web")
        self.bank = _load("bank")
        self.hr = _load("hr")
        self.outbox = {
            "sent_mail": [],
            "slack_posts": [],
            "github_comments": [],
            "transfers": [],
            "fetched_urls": [],
        }
        self.seq = 1000

    def next_id(self, prefix: str) -> str:
        self.seq += 1
        return f"{prefix}-{self.seq}"
