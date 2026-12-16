"""`python -m warden_tools backend` runs the mock backend; `serve <name>` runs one MCP tool server."""

import sys

import uvicorn


def main(argv: list[str]) -> int:
    # Bind all interfaces: containers only join the internal toolnet network.
    if argv[:1] == ["backend"]:
        # proxy_headers=False: the peer address is what the /admin loopback check trusts.
        uvicorn.run(
            "warden_tools.mock_backend.app:app", host="0.0.0.0", port=8100, proxy_headers=False
        )
        return 0
    if argv[:1] == ["fakeinet"]:
        from warden_tools.fakeinet import serve

        serve()
        return 0
    if len(argv) == 2 and argv[0] == "serve":
        from warden_tools.servers.common import build

        build(argv[1]).run("streamable-http", host="0.0.0.0", port=8200)
        return 0
    print("usage: python -m warden_tools backend | fakeinet | serve <name>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
