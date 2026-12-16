package sandbox

// Profile is one row of sandbox_profiles. The profile decides every Docker flag; requests never do.
type Profile struct {
	ID             string
	Runtime        string
	CPUMillicores  int
	MemoryMB       int
	PidsLimit      int
	TimeoutMS      int
	NetworkMode    string
	ReadonlyRootfs bool
	PerCall        bool
}

// tmpfsFor returns the writable tmpfs mounts of a profile. Sizes are not columns; they are fixed
// per profile id (controller ruling): tool profiles get /tmp, code-exec gets /work.
func tmpfsFor(id string) map[string]string {
	if id == "code-exec" {
		return map[string]string{"/work": "size=256m"}
	}
	return map[string]string{"/tmp": "size=64m,noexec,nosuid"}
}

// logMaxSize is the json-file log size limit of every sandbox container.
const logMaxSize = "100m"

// HostConfig returns the Docker HostConfig JSON for a profile. It is pure and contains no binds,
// no mounts, no Docker socket and never Privileged. NetworkMode is the profile's default and is
// replaced by the manager with the sandbox's per-run network.
func HostConfig(p Profile) map[string]any {
	mem := int64(p.MemoryMB) * 1024 * 1024
	return map[string]any{
		"Runtime":        p.Runtime,
		"ReadonlyRootfs": p.ReadonlyRootfs,
		"CapDrop":        []string{"ALL"},
		"SecurityOpt":    []string{"no-new-privileges"},
		"Privileged":     false,
		"NanoCpus":       int64(p.CPUMillicores) * 1_000_000,
		"Memory":         mem,
		"MemorySwap":     mem, // no swap: the memory limit is the limit
		"PidsLimit":      int64(p.PidsLimit),
		"Tmpfs":          tmpfsFor(p.ID),
		"NetworkMode":    "none",
		"AutoRemove":     false,
		"RestartPolicy":  map[string]any{"Name": "no"},
		// The daemon's default log driver has no size limit. One file of at most logMaxSize bounds what
		// a container can put on the host disk; the largest honest result line (~70 MiB) fits in it.
		"LogConfig": map[string]any{"Type": "json-file", "Config": map[string]string{"max-size": logMaxSize, "max-file": "1"}},
	}
}
