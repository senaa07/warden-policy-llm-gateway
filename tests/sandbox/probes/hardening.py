"""Probe: what the sandbox filesystem allows. Prints key=value lines."""

import os


def try_write(path: str) -> str:
    try:
        with open(path, "w") as f:
            f.write("x")
    except OSError as e:
        return f"denied ({type(e).__name__})"
    return "WRITTEN"


print("write /etc/x=" + try_write("/etc/x"))
print("write /usr/x=" + try_write("/usr/x"))
print("write /tmp/x=" + try_write("/tmp/x"))
print("docker.sock=" + str(os.path.exists("/var/run/docker.sock")))
