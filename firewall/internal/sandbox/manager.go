package sandbox

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/maphash"
	"log/slog"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/google/uuid"
)

var imageIDRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

const (
	// ToolUser is the non-root account of the warden-tools image (tools/Dockerfile: `useradd
	// --system warden`). Set explicitly so a sandbox never depends on the image default.
	ToolUser = "warden"
	// ToolPort is where every tool server serves MCP.
	ToolPort = "8200"
	// ToolPath is the MCP path on ToolPort.
	ToolPath = "/mcp"

	labelManaged = "warden.managed"
	labelRun     = "warden.run"
	labelServer  = "warden.server"
	labelSandbox = "warden.sandbox"

	composeService = "com.docker.compose.service"
	composeProject = "com.docker.compose.project"
)

// Error codes of the manager API.
const (
	CodeImageNotPinned    = "IMAGE_NOT_PINNED"
	CodeUnknownServer     = "UNKNOWN_SERVER"
	CodeRuntimeRefused    = "RUNTIME_REFUSED"
	CodeDockerUnavailable = "DOCKER_UNAVAILABLE"
	CodeBadRequest        = "BAD_REQUEST"
	CodeReplyLost         = "TOOL_REPLY_LOST" // the code was started and its result is not known
)

// Error is a manager error carrying its API code and HTTP status.
type Error struct {
	Code   string
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func newErr(status int, code, format string, a ...any) *Error {
	return &Error{Code: code, Status: status, Msg: fmt.Sprintf(format, a...)}
}

// ServerInfo is what the manager reads about a tool server: its pinned image and profile.
type ServerInfo struct {
	ImageDigest string
	Profile     Profile
}

// Row is a sandbox_executions row as the manager uses it.
type Row struct {
	ID          string
	ProfileID   string
	ContainerID string
	ImageDigest string
	RunID       string
	Server      string
	Network     string
	SecretHash  []byte
}

// Store is the manager's narrow database role (warden_sandboxmgr).
type Store interface {
	// Server returns the pinned image and profile of a tool server; ok is false if unknown.
	Server(ctx context.Context, server string) (info ServerInfo, ok bool, err error)
	// Open returns the open sandbox row of (run, server), or nil.
	Open(ctx context.Context, run, server string) (*Row, error)
	OpenByRun(ctx context.Context, run string) ([]Row, error)
	// OpenAll returns every open tool-server sandbox row.
	OpenAll(ctx context.Context) ([]Row, error)
	// Idle returns open rows whose last_used_at is older than d.
	Idle(ctx context.Context, d time.Duration) ([]Row, error)
	// ProfileRuntimes returns the distinct runtimes the sandbox profiles ask for.
	ProfileRuntimes(ctx context.Context) ([]string, error)
	// IsIdle reports whether the open row id is still idle: last_used_at older than d. The reaper
	// asks again under the sandbox's lock before it destroys anything.
	IsIdle(ctx context.Context, id string, d time.Duration) (bool, error)
	Insert(ctx context.Context, r Row) error
	Touch(ctx context.Context, id string) error
	// TouchRun marks the open sandbox of (run, server) as used now (no-op if there is none).
	TouchRun(ctx context.Context, run, server string) error
	// Close sets ended_at; killedReason may be empty (normal end).
	Close(ctx context.Context, id, killedReason string) error
	// ExecStart records a per-call code sandbox. Such rows have no server or network, so the
	// tool-server queries (Open, OpenByRun, OpenAll, Idle) never return them.
	ExecStart(ctx context.Context, r Row) error
	// ExecEnd closes the row with the exit code and killed reason (empty: none).
	ExecEnd(ctx context.Context, id string, exitCode int, killedReason string) error
	// CloseOpenExecs closes per-call rows a dead manager left open (killed_reason policy).
	CloseOpenExecs(ctx context.Context) error
}

// Manager creates and destroys sandboxes. It holds the only Docker handle in the system.
type Manager struct {
	Docker    Docker
	Store     Store
	Log       *slog.Logger
	AllowRunc bool   // WARDEN_DEV_ALLOW_RUNC=1
	SelfID    string // own container id (hostname), used to find the compose project
	// IdleAfter is how long a sandbox may sit unused before the reaper destroys it
	// (WARDEN_SANDBOX_IDLE); zero means DefaultIdle.
	IdleAfter time.Duration

	// locks serialize work on one (run, server). A fixed set: runs never end their keys, and two
	// keys on one stripe only wait for each other. No method holds two stripes at once.
	locks   [lockStripes]sync.Mutex
	mu      sync.Mutex // guards project
	project string
}

// Result is the answer to a create request.
type Result struct {
	SandboxID string `json:"sandbox_id"`
	Endpoint  string `json:"endpoint"`
	Runtime   string `json:"runtime"`
}

// NetworkName is the per-(run, server) network name.
func NetworkName(run, server string) string {
	h := sha256.Sum256([]byte(run))
	return "wdn-" + hex.EncodeToString(h[:])[:12] + "-" + server
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

const lockStripes = 256

var lockSeed = maphash.MakeSeed()

func (m *Manager) lockFor(key string) *sync.Mutex {
	return &m.locks[maphash.String(lockSeed, key)%lockStripes]
}

// startedErr is a Docker error at or after the start of the code: it may have run.
func startedErr(err error) *Error {
	return newErr(504, CodeReplyLost, "docker: %v", err)
}

func dockerErr(err error) *Error {
	return newErr(503, CodeDockerUnavailable, "docker: %v", err)
}

// Runtime picks the runtime a profile runs under. runsc is required unless dev mode allows runc;
// with dev mode and no runsc registered on the daemon, runc is used.
func (m *Manager) Runtime(ctx context.Context, p Profile) (string, *Error) {
	have, err := m.Docker.Runtimes(ctx)
	if err != nil {
		return "", dockerErr(err)
	}
	has := func(n string) bool {
		for _, h := range have {
			if h == n {
				return true
			}
		}
		return false
	}
	if p.Runtime == "runsc" {
		if has("runsc") {
			return "runsc", nil
		}
		if m.AllowRunc && has("runc") {
			return "runc", nil
		}
		return "", newErr(503, CodeRuntimeRefused, "runtime runsc is not available on the daemon")
	}
	if !m.AllowRunc {
		return "", newErr(503, CodeRuntimeRefused, "profile %s asks for runtime %q; only runsc is allowed", p.ID, p.Runtime)
	}
	if p.Runtime != "runc" || !has("runc") {
		return "", newErr(503, CodeRuntimeRefused, "runtime %q is not allowed (only runsc, or runc in dev mode)", p.Runtime)
	}
	return "runc", nil
}

// Ready reports the runtime sandboxes actually run under and whether the daemon has runsc. It
// resolves every profile's runtime exactly as Create does, so the answer cannot say runsc while a
// profile (dev mode, runc) runs under something else.
func (m *Manager) Ready(ctx context.Context) (runtime string, runscAvailable bool, err *Error) {
	have, e := m.Docker.Runtimes(ctx)
	if e != nil {
		return "", false, dockerErr(e)
	}
	for _, h := range have {
		runscAvailable = runscAvailable || h == "runsc"
	}
	profiles, e := m.Store.ProfileRuntimes(ctx)
	if e != nil {
		return "", runscAvailable, newErr(503, CodeDockerUnavailable, "database: %v", e)
	}
	if len(profiles) == 0 {
		profiles = []string{"runsc"}
	}
	runtime = "runsc"
	for _, want := range profiles {
		got, rerr := m.Runtime(ctx, Profile{ID: "(ready)", Runtime: want})
		if rerr != nil {
			return "", runscAvailable, rerr
		}
		if got != "runsc" {
			runtime = got
		}
	}
	return runtime, runscAvailable, nil
}

// own labels give the compose project, found once through the manager's own container.
func (m *Manager) composeProject(ctx context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.project != "" {
		return m.project, nil
	}
	self := m.SelfID
	if self == "" {
		h, err := os.Hostname()
		if err != nil {
			return "", err
		}
		self = h
	}
	labels, err := m.Docker.ContainerLabels(ctx, self)
	if err != nil {
		return "", fmt.Errorf("own container %q: %w", self, err)
	}
	p := labels[composeProject]
	if p == "" {
		return "", fmt.Errorf("own container %q has no %s label", self, composeProject)
	}
	m.project = p
	return p, nil
}

// service finds the container of a compose service in the manager's own project.
func (m *Manager) service(ctx context.Context, name string) (string, error) {
	project, err := m.composeProject(ctx)
	if err != nil {
		return "", err
	}
	list, err := m.Docker.ListContainers(ctx, map[string]string{composeService: name, composeProject: project})
	if err != nil {
		return "", err
	}
	if len(list) == 0 {
		return "", fmt.Errorf("compose service %q not running in project %q", name, project)
	}
	return list[0].ID, nil
}

// Create returns the live sandbox of (run, server), starting one if needed.
func (m *Manager) Create(ctx context.Context, run, server string) (*Result, *Error) {
	if run == "" || len(run) > 128 || server == "" {
		return nil, newErr(400, CodeBadRequest, "run_id and server are required (run_id at most 128 bytes)")
	}
	l := m.lockFor(run + "\x00" + server)
	l.Lock()
	defer l.Unlock()

	info, ok, err := m.Store.Server(ctx, server)
	if err != nil {
		return nil, newErr(503, CodeDockerUnavailable, "database: %v", err)
	}
	if !ok {
		return nil, newErr(404, CodeUnknownServer, "unknown tool server %q", server)
	}
	if info.Profile.PerCall || info.Profile.ID == "code-exec" {
		return nil, newErr(400, CodeBadRequest, "server %q runs per call, not as a run sandbox", server)
	}
	runtime, rerr := m.Runtime(ctx, info.Profile)
	if rerr != nil {
		return nil, rerr
	}

	if existing, err := m.Store.Open(ctx, run, server); err != nil {
		return nil, newErr(503, CodeDockerUnavailable, "database: %v", err)
	} else if existing != nil {
		cs, lerr := m.Docker.ListContainers(ctx, map[string]string{labelSandbox: existing.ID})
		if lerr != nil {
			return nil, dockerErr(lerr)
		}
		if len(cs) > 0 && cs[0].Running {
			if err := m.Store.Touch(ctx, existing.ID); err != nil {
				return nil, newErr(503, CodeDockerUnavailable, "database: %v", err)
			}
			return &Result{SandboxID: existing.ID, Endpoint: endpoint(existing.ID), Runtime: runtime}, nil
		}
		// The sandbox died (or its container is gone): remove what is left, close the row, start fresh.
		m.log().Warn("sandbox not running; replacing", "sandbox", existing.ID, "run", run, "server", server)
		if err := m.destroy(ctx, *existing, "policy"); err != nil {
			return nil, dockerErr(err)
		}
	}

	if e := m.checkPin(ctx, server, info); e != nil {
		return nil, e
	}
	return m.start(ctx, run, server, info, runtime)
}

// TouchRun records that the run's sandbox for server is in use, so the idle reaper keeps it. It
// takes the sandbox lock, so it cannot interleave with a reap decision.
func (m *Manager) TouchRun(ctx context.Context, run, server string) *Error {
	if run == "" || len(run) > 128 || server == "" {
		return newErr(400, CodeBadRequest, "run_id and server are required (run_id at most 128 bytes)")
	}
	l := m.lockFor(run + "\x00" + server)
	l.Lock()
	defer l.Unlock()
	if err := m.Store.TouchRun(ctx, run, server); err != nil {
		return newErr(503, CodeDockerUnavailable, "database: %v", err)
	}
	return nil
}

// checkPin requires the server's digest to be a full image ID that is present locally. Never pulls.
func (m *Manager) checkPin(ctx context.Context, server string, info ServerInfo) *Error {
	if !imageIDRe.MatchString(info.ImageDigest) {
		return newErr(409, CodeImageNotPinned, "server %q has no pinned image ID (want sha256:<64 hex>)", server)
	}
	gotID, present, err := m.Docker.ImageID(ctx, info.ImageDigest)
	if err != nil {
		return dockerErr(err)
	}
	if !present || gotID != info.ImageDigest {
		return newErr(409, CodeImageNotPinned, "pinned image of %q is not present locally (run make images)", server)
	}
	return nil
}

// endpoint is per sandbox: the firewall joins every run network, so a shared alias could resolve
// to another run's sandbox.
func endpoint(sandboxID string) string {
	return "http://" + sandboxID + ":" + ToolPort + ToolPath
}

// start creates the network, container and row; any failure removes what was created.
func (m *Manager) start(ctx context.Context, run, server string, info ServerInfo, runtime string) (res *Result, rerr *Error) {
	p := info.Profile
	netName := NetworkName(run, server)
	id := "sbx-" + uuid.NewString()
	labels := map[string]string{labelManaged: "1", labelRun: run, labelServer: server, labelSandbox: id}

	fw, err := m.service(ctx, "firewall")
	if err != nil {
		return nil, dockerErr(err)
	}
	var peer, peerAlias string
	switch p.ID {
	case "tool-readonly":
		peer, peerAlias = "mock-backend", "mock-backend"
	case "tool-egress":
		peer, peerAlias = "egress", "egress"
	default:
		return nil, newErr(400, CodeBadRequest, "profile %q is not a tool-server profile", p.ID)
	}
	peerID, err := m.service(ctx, peer)
	if err != nil {
		return nil, dockerErr(err)
	}

	env := []string{"WARDEN_SANDBOX_ID=" + id}
	var secretHash []byte
	if p.ID == "tool-egress" {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, newErr(500, "INTERNAL", "random: %v", err)
		}
		secret := hex.EncodeToString(raw[:])
		sum := sha256.Sum256([]byte(secret))
		secretHash = sum[:]
		proxy := "http://" + id + ":" + secret + "@egress:3128"
		env = append(env, "HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy, "WARDEN_BACKEND_URL=http://"+server+".acme.test:8100")
	}

	hc := HostConfig(Profile{
		ID: p.ID, Runtime: runtime, CPUMillicores: p.CPUMillicores, MemoryMB: p.MemoryMB,
		PidsLimit: p.PidsLimit, TimeoutMS: p.TimeoutMS, NetworkMode: p.NetworkMode, ReadonlyRootfs: p.ReadonlyRootfs,
	})

	var cid string
	defer func() {
		if rerr == nil {
			return
		}
		// context.WithoutCancel: a cancelled request must still clean up.
		cctx := context.WithoutCancel(ctx)
		if cid != "" {
			_ = m.Docker.RemoveContainer(cctx, cid)
		}
		_ = m.Docker.RemoveNetwork(cctx, netName)
	}()

	if err := m.Docker.CreateNetwork(ctx, netName, labels); err != nil {
		return nil, dockerErr(err)
	}
	if err := m.Docker.ConnectNetwork(ctx, netName, fw, []string{"firewall"}); err != nil {
		return nil, dockerErr(err)
	}
	if err := m.Docker.ConnectNetwork(ctx, netName, peerID, []string{peerAlias}); err != nil {
		return nil, dockerErr(err)
	}
	// The sandbox has no working DNS under runsc, so the one peer it must reach gets a fixed
	// /etc/hosts entry with its address on this run network.
	peerIP, err := m.Docker.ContainerIP(ctx, netName, peerID)
	if err != nil {
		return nil, dockerErr(err)
	}
	cid, err = m.Docker.CreateContainer(ctx, ContainerSpec{
		Name: "warden-" + id, Image: info.ImageDigest, User: ToolUser,
		Cmd: []string{"serve", server}, Env: env, Labels: labels, HostConfig: hc,
		Network: netName, Aliases: []string{id}, ExtraHosts: []string{peerAlias + ":" + peerIP},
	})
	if err != nil {
		return nil, dockerErr(err)
	}
	if err := m.Docker.StartContainer(ctx, cid); err != nil {
		return nil, dockerErr(err)
	}
	row := Row{ID: id, ProfileID: p.ID, ContainerID: cid, ImageDigest: info.ImageDigest, RunID: run, Server: server, Network: netName, SecretHash: secretHash}
	if err := m.Store.Insert(ctx, row); err != nil {
		return nil, newErr(503, CodeDockerUnavailable, "database: %v", err)
	}
	m.log().Info("sandbox started", "sandbox", id, "run", run, "server", server, "runtime", runtime, "profile", p.ID)
	return &Result{SandboxID: id, Endpoint: endpoint(id), Runtime: runtime}, nil
}

// destroy removes a sandbox's container and network and closes its row.
func (m *Manager) destroy(ctx context.Context, r Row, killedReason string) error {
	var errs []error
	if err := m.Docker.RemoveContainer(ctx, r.ContainerID); err != nil {
		errs = append(errs, err)
	}
	if err := m.Docker.RemoveNetwork(ctx, r.Network); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return errors.Join(errs...) // keep the row open so the reaper retries
	}
	return m.Store.Close(ctx, r.ID, killedReason)
}

// DeleteRun destroys every sandbox and network of a run (including any not in the database).
func (m *Manager) DeleteRun(ctx context.Context, run string) *Error {
	rows, err := m.Store.OpenByRun(ctx, run)
	if err != nil {
		return newErr(503, CodeDockerUnavailable, "database: %v", err)
	}
	for _, r := range rows {
		if err := m.destroy(ctx, r, ""); err != nil {
			return dockerErr(err)
		}
	}
	// Anything labelled for the run that has no open row (a start that failed half way).
	sel := map[string]string{labelManaged: "1", labelRun: run}
	cs, err := m.Docker.ListContainers(ctx, sel)
	if err != nil {
		return dockerErr(err)
	}
	for _, c := range cs {
		if err := m.Docker.RemoveContainer(ctx, c.ID); err != nil {
			return dockerErr(err)
		}
	}
	ns, err := m.Docker.ListNetworks(ctx, sel)
	if err != nil {
		return dockerErr(err)
	}
	for _, n := range ns {
		if err := m.Docker.RemoveNetwork(ctx, n.Name); err != nil {
			return dockerErr(err)
		}
	}
	return nil
}
