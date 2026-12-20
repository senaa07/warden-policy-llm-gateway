"""Ids that go into a firewall URL path: one strict form, checked before any request is built."""

import re

from warden_common.errors import WardenError

_ID = re.compile(r"[A-Za-z0-9_-]{1,100}")
# a segment: plain characters or a percent escape that is not `/`, `.`, `\\`, `?`, `#` or `%` itself,
# and never only dots (a `..` segment)
_SEG = r"(?!\.{1,2}(?:/|\?|$))(?:[A-Za-z0-9_.-]|%(?!2[EeFf5]|23|3[Ff]|5[Cc])[0-9A-Fa-f]{2}){1,300}"
_PATH = re.compile(rf"(/{_SEG})+(\?[A-Za-z0-9_=&%.-]{{0,300}})?")


def path_id(value: object) -> str:
    """A value, run, approval or tool-call id: letters, digits, `_` and `-` only. Anything else
    (a `/`, a dot, `%`, `#`, `?`) is an error, and nothing is sent."""
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise WardenError("BAD_REQUEST", "malformed id", 400)
    return value


def checked_path(path: str) -> str:
    """A whole firewall path (every segment a plain id or word, an optional simple query)."""
    if not _PATH.fullmatch(path):
        raise WardenError("BAD_REQUEST", "malformed path", 400)
    return path
