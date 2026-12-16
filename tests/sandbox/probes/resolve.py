"""Probe: resolve a name (argv: name). Prints the addresses or FAILED <reason>; exit 0 / 1."""

import socket
import sys

try:
    infos = socket.getaddrinfo(sys.argv[1], None)
except OSError as e:
    print(f"FAILED {type(e).__name__}: {e}")
    sys.exit(1)
print("RESOLVED", sorted({i[4][0] for i in infos}))
