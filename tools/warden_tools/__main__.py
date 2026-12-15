"""`python -m warden_tools backend` runs the mock backend (tool servers are added later)."""

import sys

import uvicorn


def main(argv: list[str]) -> int:
    if argv[:1] == ["backend"]:
        # Bind all interfaces: the container only joins the internal toolnet network.
        uvicorn.run("warden_tools.mock_backend.app:app", host="0.0.0.0", port=8100)
        return 0
    print("usage: python -m warden_tools backend", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
