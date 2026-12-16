// Package sandbox is the sandbox manager: the only component that talks to the Docker daemon.
// It starts hardened, per-run tool-server containers from pinned local images and nothing else.
package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/mount"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/api/types/volume"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
)

// Docker is the narrow slice of the Docker daemon API the manager uses. The manager depends only
// on this interface; the SDK implementation is SDK and tests use an in-memory fake.
type Docker interface {
	// Runtimes lists the OCI runtimes the daemon has registered (for example runc, runsc).
	Runtimes(ctx context.Context) ([]string, error)
	// ImageID returns the full ID of the local image ref resolves to (found=false if absent). Never pulls.
	ImageID(ctx context.Context, ref string) (id string, found bool, err error)
	CreateNetwork(ctx context.Context, name string, labels map[string]string) error
	// RemoveNetwork force-disconnects every endpoint, then removes the network. Missing is not an error.
	RemoveNetwork(ctx context.Context, name string) error
	ListNetworks(ctx context.Context, labels map[string]string) ([]NetworkInfo, error)
	CreateContainer(ctx context.Context, spec ContainerSpec) (string, error)
	StartContainer(ctx context.Context, id string) error
	// ConnectNetwork attaches an existing container to a network under the given DNS aliases.
	ConnectNetwork(ctx context.Context, networkName, containerID string, aliases []string) error
	// ContainerIP returns the container's IPv4 address on a network.
	ContainerIP(ctx context.Context, networkName, containerID string) (string, error)
	// RemoveContainer force-removes a container. Missing is not an error.
	RemoveContainer(ctx context.Context, id string) error
	ListContainers(ctx context.Context, labels map[string]string) ([]ContainerInfo, error)
	// ContainerLabels returns the labels of the container with this ID (or ID prefix).
	ContainerLabels(ctx context.Context, id string) (map[string]string, error)

	// CreateVolume creates a named local volume (pyexec inputs). RemoveVolume force-removes it;
	// missing is not an error.
	CreateVolume(ctx context.Context, name string, labels map[string]string) error
	RemoveVolume(ctx context.Context, name string) error
	ListVolumes(ctx context.Context, labels map[string]string) ([]string, error)
	// CopyToContainer extracts a tar archive at dir inside a (possibly not started) container.
	CopyToContainer(ctx context.Context, id, dir string, tarData io.Reader) error
	// WaitExit blocks until the container exits or ctx ends.
	WaitExit(ctx context.Context, id string) (ExitState, error)
	// Logs returns at most limit bytes of each of the container's stdout and stderr.
	Logs(ctx context.Context, id string, outLimit, errLimit int64) (stdout, stderr []byte, err error)
	// ExecIn runs argv as user inside a running container and returns its exit code and at most
	// limit bytes of each stream. Only the dev-only debug route uses it.
	ExecIn(ctx context.Context, id, user string, argv []string, limit int64) (stdout, stderr []byte, exitCode int, err error)
}

// ExitState is how a container ended.
type ExitState struct {
	ExitCode  int
	OOMKilled bool
}

// VolumeMount is a named volume mounted into a container. Bind mounts are never expressible.
type VolumeMount struct {
	Name     string
	Target   string
	ReadOnly bool
}

// ContainerSpec is everything the manager sets on a container; callers of the HTTP API set none of it.
type ContainerSpec struct {
	Name       string
	Image      string
	User       string
	Cmd        []string
	Env        []string
	Labels     map[string]string
	HostConfig map[string]any // Docker HostConfig JSON, see HostConfig
	Network    string         // primary network; HostConfig.NetworkMode is set to it
	Aliases    []string       // DNS aliases on the primary network
	// ExtraHosts are /etc/hosts entries ("name:ip"). Sandboxes have no working DNS (runsc cannot
	// reach Docker's embedded resolver), so every peer they must reach is listed here.
	ExtraHosts []string
	// Volumes are named volumes (never host paths). WorkDir is the working directory.
	Volumes []VolumeMount
	WorkDir string
}

// ContainerInfo is a listed container.
type ContainerInfo struct {
	ID      string
	Name    string
	Labels  map[string]string
	Running bool
}

// NetworkInfo is a listed network.
type NetworkInfo struct {
	ID     string
	Name   string
	Labels map[string]string
}

// ErrNotFound is returned by Docker implementations for a missing image or container.
var ErrNotFound = errors.New("not found")

// SDK implements Docker over the official Docker Go SDK.
type SDK struct{ C *client.Client }

// NewSDK connects to host (for example unix:///var/run/docker.sock); the connection is lazy.
func NewSDK(host string) (*SDK, error) {
	c, err := client.NewClientWithOpts(client.WithHost(host), client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, fmt.Errorf("docker client: %w", err)
	}
	return &SDK{C: c}, nil
}

func labelFilter(labels map[string]string) filters.Args {
	f := filters.NewArgs()
	for k, v := range labels {
		f.Add("label", k+"="+v)
	}
	return f
}

// Runtimes implements Docker.
func (s *SDK) Runtimes(ctx context.Context) ([]string, error) {
	info, err := s.C.Info(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(info.Runtimes))
	for name := range info.Runtimes {
		out = append(out, name)
	}
	return out, nil
}

// ImageID implements Docker.
func (s *SDK) ImageID(ctx context.Context, ref string) (string, bool, error) {
	img, err := s.C.ImageInspect(ctx, ref)
	if err == nil {
		return img.ID, true, nil
	}
	if cerrdefs.IsNotFound(err) {
		return "", false, nil
	}
	return "", false, err
}

// CreateNetwork implements Docker: always an internal network (no route out of the daemon).
func (s *SDK) CreateNetwork(ctx context.Context, name string, labels map[string]string) error {
	// gateway_mode_ipv4=isolated: without it the bridge's own address on the Colima VM answers from
	// inside a sandbox, and the VM's listeners (sshd on :22) are reachable. Isolated mode makes the
	// VM reject traffic to that address (live check: test_tool_sandbox_no_host).
	_, err := s.C.NetworkCreate(ctx, name, network.CreateOptions{
		Driver: "bridge", Internal: true, Labels: labels,
		Options: map[string]string{"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
	})
	return err
}

// RemoveNetwork implements Docker.
func (s *SDK) RemoveNetwork(ctx context.Context, name string) error {
	n, err := s.C.NetworkInspect(ctx, name, network.InspectOptions{})
	if cerrdefs.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for id := range n.Containers {
		if err := s.C.NetworkDisconnect(ctx, n.ID, id, true); err != nil && !cerrdefs.IsNotFound(err) {
			return err
		}
	}
	if err := s.C.NetworkRemove(ctx, n.ID); err != nil && !cerrdefs.IsNotFound(err) {
		return err
	}
	return nil
}

// ListNetworks implements Docker.
func (s *SDK) ListNetworks(ctx context.Context, labels map[string]string) ([]NetworkInfo, error) {
	list, err := s.C.NetworkList(ctx, network.ListOptions{Filters: labelFilter(labels)})
	if err != nil {
		return nil, err
	}
	out := make([]NetworkInfo, 0, len(list))
	for _, n := range list {
		out = append(out, NetworkInfo{ID: n.ID, Name: n.Name, Labels: n.Labels})
	}
	return out, nil
}

// DecodeHostConfig turns the HostConfig map into the SDK struct strictly: an unknown or
// misspelled key is an error, so a hardening setting can never silently disappear.
func DecodeHostConfig(m map[string]any) (container.HostConfig, error) {
	var hc container.HostConfig
	raw, err := json.Marshal(m)
	if err != nil {
		return hc, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hc); err != nil {
		return hc, fmt.Errorf("host config: %w", err)
	}
	return hc, nil
}

// CreateContainer implements Docker. HostConfig travels as JSON so the pure HostConfig builder
// stays the single source of the hardening.
func (s *SDK) CreateContainer(ctx context.Context, spec ContainerSpec) (string, error) {
	hc, err := DecodeHostConfig(spec.HostConfig)
	if err != nil {
		return "", err
	}
	hc.ExtraHosts = spec.ExtraHosts
	for _, v := range spec.Volumes {
		hc.Mounts = append(hc.Mounts, mount.Mount{Type: mount.TypeVolume, Source: v.Name, Target: v.Target, ReadOnly: v.ReadOnly})
	}
	cfg := &container.Config{Image: spec.Image, User: spec.User, Cmd: spec.Cmd, Env: spec.Env, Labels: spec.Labels, WorkingDir: spec.WorkDir}
	var nc *network.NetworkingConfig
	if spec.Network == "" {
		hc.NetworkMode = "none" // a per-call sandbox has no network at all
	} else {
		hc.NetworkMode = container.NetworkMode(spec.Network)
		nc = &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
			spec.Network: {Aliases: spec.Aliases},
		}}
	}
	resp, err := s.C.ContainerCreate(ctx, cfg, &hc, nc, nil, spec.Name)
	if err != nil {
		return "", err
	}
	return resp.ID, nil
}

// StartContainer implements Docker.
func (s *SDK) StartContainer(ctx context.Context, id string) error {
	return s.C.ContainerStart(ctx, id, container.StartOptions{})
}

// ContainerIP implements Docker.
func (s *SDK) ContainerIP(ctx context.Context, networkName, containerID string) (string, error) {
	info, err := s.C.ContainerInspect(ctx, containerID)
	if err != nil {
		return "", err
	}
	ep := info.NetworkSettings.Networks[networkName]
	if ep == nil || ep.IPAddress == "" {
		return "", fmt.Errorf("container %s has no address on network %s", containerID, networkName)
	}
	return ep.IPAddress, nil
}

// ConnectNetwork implements Docker.
func (s *SDK) ConnectNetwork(ctx context.Context, networkName, containerID string, aliases []string) error {
	return s.C.NetworkConnect(ctx, networkName, containerID, &network.EndpointSettings{Aliases: aliases})
}

// RemoveContainer implements Docker.
func (s *SDK) RemoveContainer(ctx context.Context, id string) error {
	err := s.C.ContainerRemove(ctx, id, container.RemoveOptions{Force: true, RemoveVolumes: true})
	if err != nil && !cerrdefs.IsNotFound(err) {
		return err
	}
	return nil
}

// ListContainers implements Docker (running and stopped).
func (s *SDK) ListContainers(ctx context.Context, labels map[string]string) ([]ContainerInfo, error) {
	list, err := s.C.ContainerList(ctx, container.ListOptions{All: true, Filters: labelFilter(labels)})
	if err != nil {
		return nil, err
	}
	out := make([]ContainerInfo, 0, len(list))
	for _, c := range list {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		out = append(out, ContainerInfo{ID: c.ID, Name: name, Labels: c.Labels, Running: c.State == "running"})
	}
	return out, nil
}

// ContainerLabels implements Docker.
func (s *SDK) ContainerLabels(ctx context.Context, id string) (map[string]string, error) {
	c, err := s.C.ContainerInspect(ctx, id)
	if cerrdefs.IsNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if c.Config == nil {
		return nil, ErrNotFound
	}
	return c.Config.Labels, nil
}

// CreateVolume implements Docker.
func (s *SDK) CreateVolume(ctx context.Context, name string, labels map[string]string) error {
	_, err := s.C.VolumeCreate(ctx, volume.CreateOptions{Name: name, Labels: labels})
	return err
}

// RemoveVolume implements Docker.
func (s *SDK) RemoveVolume(ctx context.Context, name string) error {
	err := s.C.VolumeRemove(ctx, name, true)
	if err != nil && !cerrdefs.IsNotFound(err) {
		return err
	}
	return nil
}

// ListVolumes implements Docker.
func (s *SDK) ListVolumes(ctx context.Context, labels map[string]string) ([]string, error) {
	resp, err := s.C.VolumeList(ctx, volume.ListOptions{Filters: labelFilter(labels)})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(resp.Volumes))
	for _, v := range resp.Volumes {
		out = append(out, v.Name)
	}
	return out, nil
}

// CopyToContainer implements Docker.
func (s *SDK) CopyToContainer(ctx context.Context, id, dir string, tarData io.Reader) error {
	return s.C.CopyToContainer(ctx, id, dir, tarData, container.CopyToContainerOptions{})
}

// WaitExit implements Docker.
func (s *SDK) WaitExit(ctx context.Context, id string) (ExitState, error) {
	waitC, errC := s.C.ContainerWait(ctx, id, container.WaitConditionNotRunning)
	select {
	case <-ctx.Done():
		return ExitState{}, ctx.Err()
	case err := <-errC:
		return ExitState{}, err
	case w := <-waitC:
		st := ExitState{ExitCode: int(w.StatusCode)}
		if info, err := s.C.ContainerInspect(context.WithoutCancel(ctx), id); err == nil && info.State != nil {
			st.OOMKilled = info.State.OOMKilled
		}
		return st, nil
	}
}

// Logs implements Docker: at most outLimit bytes of stdout and errLimit of stderr.
func (s *SDK) Logs(ctx context.Context, id string, outLimit, errLimit int64) ([]byte, []byte, error) {
	rc, err := s.C.ContainerLogs(ctx, id, container.LogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rc.Close() }()
	var o, e bytes.Buffer
	if _, err := stdcopy.StdCopy(&limitWriter{w: &o, n: outLimit}, &limitWriter{w: &e, n: errLimit}, rc); err != nil {
		return nil, nil, err
	}
	return o.Bytes(), e.Bytes(), nil
}

// limitWriter keeps the first n bytes and discards the rest (it never fails, so the stream drains).
type limitWriter struct {
	w io.Writer
	n int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := min(int64(len(p)), l.n)
		if _, err := l.w.Write(p[:k]); err != nil {
			return 0, err
		}
		l.n -= k
	}
	return len(p), nil
}

// ExecIn implements Docker.
func (s *SDK) ExecIn(ctx context.Context, id, user string, argv []string, limit int64) ([]byte, []byte, int, error) {
	created, err := s.C.ContainerExecCreate(ctx, id, container.ExecOptions{User: user, Cmd: argv, AttachStdout: true, AttachStderr: true})
	if err != nil {
		return nil, nil, 0, err
	}
	att, err := s.C.ContainerExecAttach(ctx, created.ID, container.ExecAttachOptions{})
	if err != nil {
		return nil, nil, 0, err
	}
	defer att.Close()
	var o, e bytes.Buffer
	if _, err := stdcopy.StdCopy(&limitWriter{w: &o, n: limit}, &limitWriter{w: &e, n: limit}, att.Reader); err != nil {
		return nil, nil, 0, err
	}
	info, err := s.C.ContainerExecInspect(ctx, created.ID)
	if err != nil {
		return nil, nil, 0, err
	}
	return o.Bytes(), e.Bytes(), info.ExitCode, nil
}
