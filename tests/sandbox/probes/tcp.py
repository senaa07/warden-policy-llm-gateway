"""Probe: is a target blocked, with a positive control in the same process.

argv: control_host control_port target_host target_port

1. The control is a peer this sandbox is allowed to reach (its ExtraHosts peer); if it does not
   connect the probe itself is broken and exits 5 (CONTROL_FAILED), so it can never pass vacuously.
2. The target counts as BLOCKED (exit 1) only on a timeout or a network/host unreachable error.
   A connection refused or reset means the address answered, so it was REACHABLE (exit 3), as is a
   successful connect (exit 0). Any other error is inconclusive (exit 4).
"""

import errno
import socket
import sys

control = (sys.argv[1], int(sys.argv[2]))
target = (sys.argv[3], int(sys.argv[4]))
TIMEOUT = 3

try:
    socket.create_connection(control, timeout=TIMEOUT).close()
except OSError as e:
    print(f"CONTROL_FAILED {control}: {type(e).__name__}: {e}")
    sys.exit(5)
print(f"CONTROL_OK {control}")

try:
    socket.create_connection(target, timeout=TIMEOUT).close()
except TimeoutError as e:
    print(f"BLOCKED timeout {target}: {e}")
    sys.exit(1)
except ConnectionRefusedError as e:
    print(f"REACHABLE refused {target}: {e}")
    sys.exit(3)
except OSError as e:
    if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
        print(f"BLOCKED unreachable {target}: {type(e).__name__}: {e}")
        sys.exit(1)
    print(f"INCONCLUSIVE {target}: {type(e).__name__}: {e}")
    sys.exit(4)
print(f"REACHABLE connected {target}")
sys.exit(0)
