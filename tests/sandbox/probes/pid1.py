"""Probe: the security state of the sandbox's main process (PID 1), not of the exec'd probe."""

with open("/proc/1/status") as f:
    st = dict(ln.split(":\t", 1) for ln in f.read().splitlines() if ":\t" in ln)
print("uid=" + st["Uid"].split()[0])
print("CapEff=" + st["CapEff"].strip())
print("CapBnd=" + st["CapBnd"].strip())
print("CapPrm=" + st["CapPrm"].strip())
print("NoNewPrivs=" + st.get("NoNewPrivs", "missing").strip())
