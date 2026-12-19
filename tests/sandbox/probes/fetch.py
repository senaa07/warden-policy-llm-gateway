"""Probe: GET a URL the way a tool does (urllib honours HTTP_PROXY from the environment)."""

import sys
import urllib.error
import urllib.request

try:
    with urllib.request.urlopen(sys.argv[1], timeout=10) as r:
        print("STATUS", r.status, r.read(200).decode("utf-8", "replace"))
except urllib.error.HTTPError as e:
    print("HTTPERROR", e.code, e.read(200).decode("utf-8", "replace"))
    sys.exit(2)
except OSError as e:
    print(f"FAILED {type(e).__name__}: {e}")
    sys.exit(1)
