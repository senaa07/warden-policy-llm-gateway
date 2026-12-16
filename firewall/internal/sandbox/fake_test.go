package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// fakeDocker is an in-memory Docker.
const testImage = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type fakeDocker struct {
	mu         sync.Mutex
	runtimes   []string
	images     map[string]bool
	containers map[string]*fakeCtr
	networks   map[string]*NetworkInfo
	own        map[string]string
	creates    int
	volumes    map[string]map[string]string
	specs      []ContainerSpec // every container ever created, in order
	removed    []string        // names of removed containers
	removedVol []string
	copies     map[string][]byte // container name -> tar copied in
	// exec scripting
	exit   ExitState
	hang   bool   // WaitExit blocks until ctx ends
	logOut []byte // the code container's stdout
	logErr []byte
	execs  []string // "user:argv" of every ExecIn
	pulls  int
	seq    int
}

type fakeCtr struct {
	ContainerInfo
	Spec    ContainerSpec
	Started bool
	Nets    map[string][]string
}

func newFakeDocker() *fakeDocker {
	f := &fakeDocker{
		runtimes: []string{"runc", "runsc"}, images: map[string]bool{testImage: true},
		containers: map[string]*fakeCtr{}, networks: map[string]*NetworkInfo{},
		volumes: map[string]map[string]string{}, copies: map[string][]byte{},
		own: map[string]string{composeProject: "warden"},
	}
	f.addService("firewall")
	f.addService("mock-backend")
	f.addService("egress")
	return f
}

func (f *fakeDocker) addService(name string) {
	f.seq++
	id := fmt.Sprintf("svc%d", f.seq)
	f.containers[id] = &fakeCtr{ContainerInfo: ContainerInfo{ID: id, Name: name,
		Labels: map[string]string{composeService: name, composeProject: "warden"}}, Started: true, Nets: map[string][]string{}}
}

func (f *fakeDocker) Runtimes(context.Context) ([]string, error) { return f.runtimes, nil }

func (f *fakeDocker) ImageID(_ context.Context, ref string) (string, bool, error) {
	return ref, f.images[ref], nil
}

func (f *fakeDocker) CreateNetwork(_ context.Context, name string, labels map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.networks[name]; ok {
		return fmt.Errorf("network %s exists", name)
	}
	f.networks[name] = &NetworkInfo{ID: "n-" + name, Name: name, Labels: labels}
	return nil
}

func (f *fakeDocker) RemoveNetwork(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.networks, name)
	for _, c := range f.containers {
		delete(c.Nets, name)
	}
	return nil
}

func matches(have, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func (f *fakeDocker) ListNetworks(_ context.Context, labels map[string]string) ([]NetworkInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []NetworkInfo
	for _, n := range f.networks {
		if matches(n.Labels, labels) {
			out = append(out, *n)
		}
	}
	return out, nil
}

func (f *fakeDocker) CreateContainer(_ context.Context, s ContainerSpec) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates++
	f.specs = append(f.specs, s)
	f.seq++
	id := fmt.Sprintf("ctr%d", f.seq)
	f.containers[id] = &fakeCtr{ContainerInfo: ContainerInfo{ID: id, Name: s.Name, Labels: s.Labels}, Spec: s,
		Nets: map[string][]string{s.Network: s.Aliases}}
	return id, nil
}

func (f *fakeDocker) ContainerIP(_ context.Context, n, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.containers[id].Nets[n]; !ok {
		return "", fmt.Errorf("%s not on %s", id, n)
	}
	return "10.9.0." + id[len(id)-1:], nil // deterministic and distinct per container
}

func (f *fakeDocker) StartContainer(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.containers[id].Started = true
	return nil
}

func (f *fakeDocker) ConnectNetwork(_ context.Context, n, id string, aliases []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.containers[id].Nets[n] = aliases
	return nil
}

func (f *fakeDocker) RemoveContainer(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c, ok := f.containers[id]; ok {
		f.removed = append(f.removed, c.Name)
	}
	delete(f.containers, id)
	return nil
}

func (f *fakeDocker) ListContainers(_ context.Context, labels map[string]string) ([]ContainerInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []ContainerInfo
	for _, c := range f.containers {
		if matches(c.Labels, labels) {
			ci := c.ContainerInfo
			ci.Running = c.Started
			out = append(out, ci)
		}
	}
	return out, nil
}

func (f *fakeDocker) ContainerLabels(context.Context, string) (map[string]string, error) {
	return f.own, nil
}

func (f *fakeDocker) CreateVolume(_ context.Context, name string, labels map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.volumes[name] = labels
	return nil
}

func (f *fakeDocker) RemoveVolume(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.volumes[name]; ok {
		f.removedVol = append(f.removedVol, name)
	}
	delete(f.volumes, name)
	return nil
}

func (f *fakeDocker) ListVolumes(_ context.Context, labels map[string]string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for n, l := range f.volumes {
		if matches(l, labels) {
			out = append(out, n)
		}
	}
	return out, nil
}

func (f *fakeDocker) CopyToContainer(_ context.Context, id, _ string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.copies[f.containers[id].Name] = b
	return nil
}

func (f *fakeDocker) WaitExit(ctx context.Context, _ string) (ExitState, error) {
	if f.hang {
		<-ctx.Done()
		return ExitState{}, ctx.Err()
	}
	return f.exit, nil
}

func (f *fakeDocker) Logs(context.Context, string, int64, int64) ([]byte, []byte, error) {
	if f.logOut == nil && f.logErr == nil {
		return nil, nil, errors.New("no logs scripted")
	}
	return f.logOut, f.logErr, nil
}

func (f *fakeDocker) ExecIn(_ context.Context, id, user string, argv []string, _ int64) ([]byte, []byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.containers[id]; !ok {
		return nil, nil, 0, ErrNotFound
	}
	f.execs = append(f.execs, user+":"+strings.Join(argv, " "))
	return []byte("out"), nil, 3, nil
}

// sandboxes returns the managed containers' ids, sorted.
func (f *fakeDocker) sandboxes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []string
	for id, c := range f.containers {
		if c.Labels[labelManaged] == "1" {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// fakeStore is an in-memory Store.
type fakeStore struct {
	mu      sync.Mutex
	servers map[string]ServerInfo
	rows    map[string]*fakeRow
	execs   []*fakeExec
	skew    time.Duration // added to the wall clock, to age sandboxes without sleeping
	// afterIdle runs once Idle has produced its candidates (a test hook for a use that lands
	// between the reaper's candidate query and its decision).
	afterIdle func()
}

// advance makes every sandbox d older.
func (s *fakeStore) advance(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.skew += d
}

func (s *fakeStore) now() time.Time { return time.Now().Add(s.skew) }

type fakeExec struct {
	Row
	Ended  bool
	Exit   int
	Reason string
}

type fakeRow struct {
	Row
	Closed   bool
	Reason   string
	LastUsed time.Time
}

func newFakeStore() *fakeStore {
	ro := Profile{ID: "tool-readonly", Runtime: "runsc", CPUMillicores: 500, MemoryMB: 256, PidsLimit: 64, TimeoutMS: 10000, NetworkMode: "none", ReadonlyRootfs: true}
	return &fakeStore{servers: map[string]ServerInfo{
		"weather": {ImageDigest: testImage, Profile: ro},
		"docs":    {ImageDigest: testImage, Profile: ro},
		"pyexec":  {ImageDigest: testImage, Profile: Profile{ID: "code-exec", Runtime: "runsc", CPUMillicores: 1000, MemoryMB: 1024, PidsLimit: 64, TimeoutMS: 60000, NetworkMode: "none", ReadonlyRootfs: true, PerCall: true}},
	}, rows: map[string]*fakeRow{}}
}

func (s *fakeStore) Server(_ context.Context, n string) (ServerInfo, bool, error) {
	i, ok := s.servers[n]
	return i, ok, nil
}

func (s *fakeStore) sel(pred func(*fakeRow) bool) []Row {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Row
	for _, r := range s.rows {
		if !r.Closed && pred(r) {
			out = append(out, r.Row)
		}
	}
	return out
}

func (s *fakeStore) Open(_ context.Context, run, server string) (*Row, error) {
	rs := s.sel(func(r *fakeRow) bool { return r.RunID == run && r.Server == server })
	if len(rs) == 0 {
		return nil, nil
	}
	return &rs[0], nil
}

func (s *fakeStore) OpenByRun(_ context.Context, run string) ([]Row, error) {
	return s.sel(func(r *fakeRow) bool { return r.RunID == run }), nil
}

func (s *fakeStore) OpenAll(context.Context) ([]Row, error) {
	return s.sel(func(*fakeRow) bool { return true }), nil
}

func (s *fakeStore) ProfileRuntimes(context.Context) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, i := range s.servers {
		if !seen[i.Profile.Runtime] {
			seen[i.Profile.Runtime] = true
			out = append(out, i.Profile.Runtime)
		}
	}
	return out, nil
}

func (s *fakeStore) Idle(_ context.Context, d time.Duration) ([]Row, error) {
	s.mu.Lock()
	var out []Row
	for _, r := range s.rows {
		if !r.Closed && s.now().Sub(r.LastUsed) > d {
			out = append(out, r.Row)
		}
	}
	hook := s.afterIdle
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return out, nil
}

func (s *fakeStore) IsIdle(_ context.Context, id string, d time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.rows[id]
	return r != nil && !r.Closed && s.now().Sub(r.LastUsed) > d, nil
}

func (s *fakeStore) TouchRun(_ context.Context, run, server string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if !r.Closed && r.RunID == run && r.Server == server {
			r.LastUsed = s.now()
		}
	}
	return nil
}

func (s *fakeStore) Insert(_ context.Context, r Row) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[r.ID] = &fakeRow{Row: r, LastUsed: s.now()}
	return nil
}

func (s *fakeStore) ExecStart(_ context.Context, r Row) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.execs = append(s.execs, &fakeExec{Row: r, Exit: -2})
	return nil
}

func (s *fakeStore) ExecEnd(_ context.Context, id string, exit int, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.execs {
		if e.ID == id {
			e.Ended, e.Exit, e.Reason = true, exit, reason
		}
	}
	return nil
}

func (s *fakeStore) CloseOpenExecs(context.Context) error { return nil }

func (s *fakeStore) Touch(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[id].LastUsed = s.now()
	return nil
}

func (s *fakeStore) Close(_ context.Context, id, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[id].Closed, s.rows[id].Reason = true, reason
	return nil
}
