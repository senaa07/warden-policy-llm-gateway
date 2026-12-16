"""Probe: what the sandbox process may do. Prints uid, effective capabilities, write results."""

import os


def try_write(path: str) -> str:
    try:
        with open(path, "w") as f:
            f.write("x")
    except OSError as e:
        return f"denied ({type(e).__name__})"
    return "WRITTEN"


with open("/proc/self/status") as status:
    caps = next(ln.split()[1] for ln in status if ln.startswith("CapEff"))
print("uid=", os.getuid(), sep="")
print("CapEff=", caps, sep="")
print("write /etc/x=", try_write("/etc/x"), sep="")
print("write /usr/x=", try_write("/usr/x"), sep="")
print("write /tmp/x=", try_write("/tmp/x"), sep="")
print("docker.sock=", os.path.exists("/var/run/docker.sock"), sep="")
