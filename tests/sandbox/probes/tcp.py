"""Probe: try a TCP connect (argv: host port). Prints CONNECTED or FAILED <reason>; exit 0 / 1."""

import socket
import sys

host, port = sys.argv[1], int(sys.argv[2])
try:
    socket.create_connection((host, port), timeout=4).close()
except OSError as e:
    print(f"FAILED {type(e).__name__}: {e}")
    sys.exit(1)
print("CONNECTED")
