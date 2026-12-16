"""Probe: try the default gateway of the sandbox (argv: port). exit 0 = connected, 1 = failed or none."""

import socket
import sys


def default_gateway() -> str | None:
    with open("/proc/net/route") as f:
        next(f)
        for ln in f:
            cols = ln.split()
            if cols[1] == "00000000":
                raw = bytes.fromhex(cols[2])[::-1]
                return ".".join(str(b) for b in raw)
    return None


gw = default_gateway()
if gw is None:
    print("NO_GATEWAY")
    sys.exit(1)
try:
    socket.create_connection((gw, int(sys.argv[1])), timeout=4).close()
except OSError as e:
    print(f"FAILED {gw}: {type(e).__name__}: {e}")
    sys.exit(1)
print(f"CONNECTED {gw}")
