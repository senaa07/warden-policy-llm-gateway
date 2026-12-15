def normalize_tag(tag: str) -> str:
    """`name` -> `name:latest`. Tags are case-sensitive and never trimmed."""
    if not tag or tag != tag.strip() or any(c.isspace() for c in tag):
        raise ValueError(f"invalid model tag: {tag!r}")
    return tag if ":" in tag else f"{tag}:latest"


def registry_id(tag: str, digest: str) -> str:
    return f"{normalize_tag(tag)}@{digest.removeprefix('sha256:')[:12]}"
