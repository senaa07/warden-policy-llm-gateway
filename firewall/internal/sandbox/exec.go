package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strings"
	"time"
)

// Limits of the exec API and of what a run may return (Review Focus 5).
const (
	ExecServer    = "pyexec"
	MaxCodeChars  = 20000
	MaxInputs     = 8
	MaxInputBytes = 32 << 20 // decoded, all inputs together
	MaxExecBody   = 48 << 20 // request body: base64 of MaxInputBytes plus the envelope
	StreamCap     = 1 << 20
	MaxFiles      = 10
	FileCap       = 5 << 20

	resultMarker   = "WARDEN_RESULT "
	codeFile       = ".code.py"
	pyexecUser     = "pyexec"
	pidsMarker     = "WARDEN_PIDS_LIMIT"
	logCap         = 96 << 20      // stdout: the largest honest result line is about 70 MiB
	errLogCap      = 2 * StreamCap // stderr carries no result; only the runner's own diagnostics
	maxNameLen     = 128
	cleanupTimeout = 30 * time.Second
)

var (
	inputNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	idRe        = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// Killed reasons recorded in sandbox_executions and returned to the caller.
const (
	KilledTimeout = "timeout"
	KilledOOM     = "oom"
	KilledPids    = "pids"
)

// ExecInput is one input value: the firewall read it, the manager only passes the bytes through.
type ExecInput struct {
	Name string `json:"name"`
	B64  string `json:"b64"`
}

// ExecRequest is the body of POST /v1/exec. Input bytes are never logged or stored.
type ExecRequest struct {
	RunID  string      `json:"run_id"`
	CallID string      `json:"call_id"`
	Code   string      `json:"code"`
	Inputs []ExecInput `json:"inputs"`
}

// ExecFile is one file the code wrote to /work/out.
type ExecFile struct {
	Name string `json:"name"`
	B64  string `json:"b64"`
}

// ExecResult is the answer to an exec request.
type ExecResult struct {
	ExitCode     int        `json:"exit_code"`
	StdoutB64    string     `json:"stdout_b64"`
	StderrB64    string     `json:"stderr_b64"`
	Files        []ExecFile `json:"files"`
	Truncated    bool       `json:"truncated"`
	KilledReason string     `json:"killed_reason"`
}

// runnerResult is what the runner inside the sandbox prints. It is untrusted (the code under
// test runs in the same container), so it is validated and capped again here.
type runnerResult struct {
	ExitCode  int        `json:"exit_code"`
	StdoutB64 string     `json:"stdout_b64"`
	StderrB64 string     `json:"stderr_b64"`
	Files     []ExecFile `json:"files"`
	Truncated bool       `json:"truncated"`
	PidsLimit bool       `json:"pids_limit"`
}

func validateExec(r *ExecRequest) ([][]byte, *Error) {
	if r.RunID == "" || len(r.RunID) > 128 || !idRe.MatchString(r.CallID) {
		return nil, newErr(400, CodeBadRequest, "run_id (at most 128 bytes) and call_id ([A-Za-z0-9_-], at most 64) are required")
	}
	if r.Code == "" || len([]rune(r.Code)) > MaxCodeChars {
		return nil, newErr(400, CodeBadRequest, "code must be 1 to %d characters", MaxCodeChars)
	}
	if len(r.Inputs) > MaxInputs {
		return nil, newErr(400, CodeBadRequest, "at most %d inputs", MaxInputs)
	}
	seen := map[string]bool{}
	total := 0
	var inputs [][]byte
	for _, in := range r.Inputs {
		if !inputNameRe.MatchString(in.Name) || seen[in.Name] {
			return nil, newErr(400, CodeBadRequest, "input names must be unique and match %s", inputNameRe)
		}
		seen[in.Name] = true
		b, err := base64.StdEncoding.DecodeString(in.B64)
		if err != nil {
			return nil, newErr(400, CodeBadRequest, "input %q is not base64", in.Name)
		}
		if total += len(b); total > MaxInputBytes {
			return nil, newErr(413, CodeBadRequest, "inputs exceed %d bytes", MaxInputBytes)
		}
		inputs = append(inputs, b)
	}
	return inputs, nil
}

// inputsTar builds the archive extracted at /in: the inputs and the code file, world-readable.
func inputsTar(names []string, data [][]byte, code string) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o444, Size: int64(len(b)), Typeflag: tar.TypeReg, Uid: 10001, Gid: 10001}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	for i, n := range names {
		if err := add(n, data[i]); err != nil {
			return nil, err
		}
	}
	if err := add(codeFile, []byte(code)); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Exec runs code in a fresh per-call sandbox: new volume, filled by a short-lived helper, code
// container with the volume read-only at /in and no network, then everything is removed.
func (m *Manager) Exec(ctx context.Context, req ExecRequest) (*ExecResult, *Error) {
	inputs, verr := validateExec(&req)
	if verr != nil {
		return nil, verr
	}
	info, ok, err := m.Store.Server(ctx, ExecServer)
	if err != nil {
		return nil, newErr(503, CodeDockerUnavailable, "database: %v", err)
	}
	if !ok {
		return nil, newErr(404, CodeUnknownServer, "unknown tool server %q", ExecServer)
	}
	if info.Profile.ID != "code-exec" {
		return nil, newErr(400, CodeBadRequest, "server %q is not a code-exec server", ExecServer)
	}
	runtime, rerr := m.Runtime(ctx, info.Profile)
	if rerr != nil {
		return nil, rerr
	}
	if e := m.checkPin(ctx, ExecServer, info); e != nil {
		return nil, e
	}
	names := make([]string, len(req.Inputs))
	for i, in := range req.Inputs {
		names[i] = in.Name
	}
	archive, err := inputsTar(names, inputs, req.Code)
	if err != nil {
		return nil, newErr(500, "INTERNAL", "tar: %v", err)
	}

	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, newErr(500, "INTERNAL", "random: %v", err)
	}
	id := "exec-" + req.CallID + "-" + hex.EncodeToString(rnd[:])
	labels := map[string]string{labelManaged: "1", labelRun: req.RunID, labelServer: ExecServer, labelSandbox: id}
	p := info.Profile
	hc := HostConfig(Profile{
		ID: p.ID, Runtime: runtime, CPUMillicores: p.CPUMillicores, MemoryMB: p.MemoryMB,
		PidsLimit: p.PidsLimit, TimeoutMS: p.TimeoutMS, NetworkMode: p.NetworkMode, ReadonlyRootfs: p.ReadonlyRootfs,
	})
	vol := "wdv-" + id
	row := Row{ID: id, ProfileID: p.ID, ImageDigest: info.ImageDigest, RunID: req.RunID, Server: ExecServer, ContainerID: "warden-" + id}

	// Everything created is removed on every path, also when the request was cancelled.
	var hid, cid string
	rowOpen := false
	exit, killed := -1, ""
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		for _, c := range []string{cid, hid} {
			if c != "" {
				if err := m.Docker.RemoveContainer(cctx, c); err != nil {
					m.log().Error("exec cleanup: container", "sandbox", id, "err", err)
				}
			}
		}
		if err := m.Docker.RemoveVolume(cctx, vol); err != nil {
			m.log().Error("exec cleanup: volume", "sandbox", id, "err", err)
		}
		if rowOpen {
			if err := m.Store.ExecEnd(cctx, id, exit, killed); err != nil {
				m.log().Error("exec cleanup: row", "sandbox", id, "err", err)
			}
		}
	}()

	if err := m.Store.ExecStart(ctx, row); err != nil {
		return nil, newErr(503, CodeDockerUnavailable, "database: %v", err)
	}
	rowOpen = true
	if err := m.Docker.CreateVolume(ctx, vol, labels); err != nil {
		return nil, dockerErr(err)
	}
	// The helper never starts: the archive is extracted straight into the volume (its only mount).
	hid, err = m.Docker.CreateContainer(ctx, ContainerSpec{
		Name: "warden-fill-" + id, Image: info.ImageDigest, User: pyexecUser, Labels: labels, HostConfig: hc,
		Volumes: []VolumeMount{{Name: vol, Target: "/in"}},
	})
	if err != nil {
		return nil, dockerErr(err)
	}
	if err := m.Docker.CopyToContainer(ctx, hid, "/in", bytes.NewReader(archive)); err != nil {
		return nil, dockerErr(err)
	}
	if err := m.Docker.RemoveContainer(ctx, hid); err != nil {
		return nil, dockerErr(err)
	}
	hid = ""

	cid, err = m.Docker.CreateContainer(ctx, ContainerSpec{
		Name: row.ContainerID, Image: info.ImageDigest, User: pyexecUser, Cmd: []string{"/in/" + codeFile},
		Labels: labels, HostConfig: hc, WorkDir: "/work",
		Volumes: []VolumeMount{{Name: vol, Target: "/in", ReadOnly: true}},
	})
	if err != nil {
		return nil, dockerErr(err)
	}
	if err := m.Docker.StartContainer(ctx, cid); err != nil {
		return nil, startedErr(err)
	}
	wctx, cancel := context.WithTimeout(ctx, time.Duration(p.TimeoutMS)*time.Millisecond)
	defer cancel()
	st, werr := m.Docker.WaitExit(wctx, cid)
	switch {
	case werr != nil && errors.Is(wctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil:
		// The wall clock ended it; the deferred cleanup force-removes the container.
		killed = KilledTimeout
		return &ExecResult{ExitCode: -1, Files: []ExecFile{}, KilledReason: killed}, nil
	case werr != nil:
		return nil, startedErr(werr)
	}
	exit = st.ExitCode
	if st.OOMKilled {
		killed = KilledOOM
	}
	lctx, lcancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer lcancel()
	so, se, lerr := m.Docker.Logs(lctx, cid, logCap, errLogCap)
	if lerr != nil {
		return nil, startedErr(lerr)
	}
	res, pids, hadResult := parseRun(so, se)
	if !hadResult {
		res.ExitCode = exit // killed or crashed before the runner could report
	}
	if pids && killed == "" {
		killed = KilledPids
	}
	res.KilledReason = killed
	exit = res.ExitCode
	return res, nil
}

// parseRun turns the container's output into a capped, validated result. The last marker line is
// the runner's; without one (killed, crashed) the raw streams are all there is.
func parseRun(stdout, stderr []byte) (res *ExecResult, pids, hadResult bool) {
	res = &ExecResult{Files: []ExecFile{}}
	line := lastMarkerLine(stdout)
	if line == nil {
		so, tr1 := capBytes(stdout, StreamCap)
		se, tr2 := capBytes(stderr, StreamCap)
		res.StdoutB64, res.StderrB64, res.Truncated = base64.StdEncoding.EncodeToString(so), base64.StdEncoding.EncodeToString(se), tr1 || tr2
		return res, bytes.Contains(se, []byte(pidsMarker)), false
	}
	var rr runnerResult
	if err := json.Unmarshal(line, &rr); err != nil {
		res.ExitCode = 1
		res.StderrB64 = base64.StdEncoding.EncodeToString([]byte("sandbox runner result was malformed"))
		res.Truncated = true
		return res, false, true
	}
	res.ExitCode, res.Truncated = rr.ExitCode, rr.Truncated
	res.StdoutB64, res.Truncated = recap(rr.StdoutB64, res.Truncated)
	res.StderrB64, res.Truncated = recap(rr.StderrB64, res.Truncated)
	for _, f := range rr.Files {
		b, err := base64.StdEncoding.DecodeString(f.B64)
		if err != nil || !validFileName(f.Name) || len(b) > FileCap || len(res.Files) >= MaxFiles {
			res.Truncated = true
			continue
		}
		res.Files = append(res.Files, ExecFile{Name: f.Name, B64: f.B64})
	}
	return res, rr.PidsLimit, true
}

func lastMarkerLine(out []byte) []byte {
	i := bytes.LastIndex(out, []byte("\n"+resultMarker))
	if i < 0 {
		return nil
	}
	line := out[i+1+len(resultMarker):]
	if j := bytes.IndexByte(line, '\n'); j >= 0 {
		line = line[:j]
	}
	return line
}

func capBytes(b []byte, n int) ([]byte, bool) {
	if len(b) > n {
		return b[:n], true
	}
	return b, false
}

func recap(b64 string, truncated bool) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", true
	}
	b, tr := capBytes(b, StreamCap)
	return base64.StdEncoding.EncodeToString(b), truncated || tr
}

func validFileName(n string) bool {
	if n == "" || len(n) > maxNameLen || strings.ContainsRune(n, 0) || strings.HasPrefix(n, "/") {
		return false
	}
	for _, seg := range strings.Split(n, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return path.Clean(n) == n
}
