// Package mcpclient holds the firewall's MCP sessions to tool servers: one session per
// (run, server), tools/list with pagination, and tools/call carrying _meta.
package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ToolDef is a tool definition as the server advertises it, reduced to the fields that
// are pinned (design 6.5): name, description and both schemas as raw JSON.
type ToolDef struct {
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"inputSchema"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
}

// CallResult is the outcome of tools/call. A tool-reported error is IsError, not a Go error.
type CallResult struct {
	IsError    bool
	Text       string // text content blocks, joined with newlines
	NonText    int    // content blocks that are not text (image, resource, ...); they are not carried
	Structured any
}

// TransportFunc builds the transport for one new connection to a tool server on behalf of a
// run. Sandboxed servers get a per-run sandbox; runID is ignored by fixed-URL transports.
type TransportFunc func(ctx context.Context, runID, server string) (mcp.Transport, error)

// ErrUnknownServer is returned when no transport is configured for a server name.
var ErrUnknownServer = errors.New("mcpclient: unknown tool server")

// HTTPClient is shared by all tool server connections. It is Go's default client, except that it
// keeps more than 2 idle connections per server, so parallel calls do not dial again each time.
var HTTPClient = func() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = 32
	return &http.Client{Transport: t}
}()

// HTTPTransport dials streamable-HTTP endpoints by server name; it ignores the run id.
func HTTPTransport(urls map[string]string) TransportFunc {
	return func(_ context.Context, _, server string) (mcp.Transport, error) {
		u, ok := urls[server]
		if !ok {
			return nil, fmt.Errorf("%w %q", ErrUnknownServer, server)
		}
		return &mcp.StreamableClientTransport{Endpoint: u, HTTPClient: HTTPClient}, nil
	}
}

// ErrListCached is returned when a server's tools/list result carries a positive ttlMs. The
// SDK would then serve later tools/list calls from its client-side cache, which would defeat
// the per-call re-list that rug-pull detection relies on, so such servers fail closed.
var ErrListCached = errors.New("TOOL_LIST_CACHEABLE: server advertises a tools/list TTL; live re-list cannot be guaranteed")

// Session is a connected MCP client session to one tool server.
type Session struct {
	server  string
	cs      *mcp.ClientSession
	changed atomic.Bool
	onDead  func(*Session) // set by Manager for tracked sessions; evicts on transport failure
}

// isTransportErr reports whether err means the connection is unusable (as opposed to a
// protocol-level or tool-level error, or the caller's own cancellation).
func isTransportErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var ne net.Error
	return errors.Is(err, mcp.ErrConnectionClosed) || errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.As(err, &ne)
}

func (s *Session) noteErr(err error) {
	if isTransportErr(err) && s.onDead != nil {
		s.onDead(s)
	}
}

// Server returns the tool server name.
func (s *Session) Server() string { return s.server }

// Changed reports whether the server sent notifications/tools/list_changed since the last
// ClearChanged. It is advisory: callers re-list before every call regardless.
func (s *Session) Changed() bool { return s.changed.Load() }

// ClearChanged resets the list_changed flag.
func (s *Session) ClearChanged() { s.changed.Store(false) }

// Close ends the session.
func (s *Session) Close() error { return s.cs.Close() }

// ListTools returns all tools the server currently advertises (all pages).
func (s *Session) ListTools(ctx context.Context) ([]ToolDef, error) {
	var out []ToolDef
	cursor := ""
	for {
		res, err := s.cs.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			s.noteErr(err)
			return nil, fmt.Errorf("mcpclient: tools/list %s: %w", s.server, err)
		}
		if res.GetTTLMs() > 0 {
			return nil, fmt.Errorf("mcpclient: tools/list %s: %w", s.server, ErrListCached)
		}
		for _, t := range res.Tools {
			d, err := toDef(t)
			if err != nil {
				return nil, fmt.Errorf("mcpclient: tool %q on %s: %w", t.Name, s.server, err)
			}
			out = append(out, d)
		}
		if res.NextCursor == "" {
			return out, nil
		}
		cursor = res.NextCursor
	}
}

func toDef(t *mcp.Tool) (ToolDef, error) {
	in, err := json.Marshal(t.InputSchema)
	if err != nil {
		return ToolDef{}, err
	}
	d := ToolDef{Name: t.Name, Description: t.Description, InputSchema: in}
	if t.OutputSchema != nil {
		if d.OutputSchema, err = json.Marshal(t.OutputSchema); err != nil {
			return ToolDef{}, err
		}
	}
	return d, nil
}

// CallTool invokes a tool; meta is sent as the request's _meta (e.g. warden_credential).
func (s *Session) CallTool(ctx context.Context, name string, args, meta map[string]any) (*CallResult, error) {
	params := &mcp.CallToolParams{Name: name, Arguments: args}
	if len(meta) > 0 {
		params.Meta = mcp.Meta(meta)
	}
	res, err := s.cs.CallTool(ctx, params)
	if err != nil {
		s.noteErr(err)
		return nil, fmt.Errorf("mcpclient: tools/call %s.%s: %w", s.server, name, err)
	}
	var texts []string
	nonText := 0
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			texts = append(texts, tc.Text)
		} else {
			nonText++
		}
	}
	return &CallResult{IsError: res.IsError, Text: strings.Join(texts, "\n"), NonText: nonText, Structured: res.StructuredContent}, nil
}

type key struct{ runID, server string }

// entry is one tracked (run, server) session; ready closes when connecting finished.
type entry struct {
	ready chan struct{}
	s     *Session
	err   error
	// touched is when the sandbox behind this session was last reported in use (unix nanos).
	touched atomic.Int64
}

// Manager opens and caches sessions per (run, server).
type Manager struct {
	transport TransportFunc
	onChanged atomic.Pointer[func(*Session)]
	releaser  atomic.Pointer[ReleaseFunc]
	toucher   atomic.Pointer[TouchFunc]
	// TouchEvery is the longest a cached session goes without telling the sandbox manager it is
	// in use; zero means DefaultTouchEvery.
	TouchEvery time.Duration

	mu       sync.Mutex
	sessions map[key]*entry
	closed   map[string]time.Time // runs closed by CloseRun: Get never reconnects them
}

// ErrRunClosed is returned by Get for a run CloseRun already ended (halt, kill switch).
var ErrRunClosed = errors.New("mcpclient: run is closed")

// closedTTL bounds the closed-run marker; capability tokens live far shorter (15 min).
const closedTTL = time.Hour

// NewManager returns a Manager that connects through transport.
func NewManager(transport TransportFunc) *Manager {
	return &Manager{transport: transport, sessions: map[key]*entry{}, closed: map[string]time.Time{}}
}

// SetOnListChanged sets the callback run (in its own goroutine) when any session receives
// notifications/tools/list_changed. It is safe to call while sessions are open.
func (m *Manager) SetOnListChanged(f func(*Session)) { m.onChanged.Store(&f) }

// ReleaseFunc destroys everything a run holds outside the firewall (its sandboxes).
type ReleaseFunc func(ctx context.Context, runID string) error

// SetReleaser sets the function CloseRun calls to free a run's sandboxes. It runs detached
// from the caller (retried once, errors logged), also when a connect finishes after CloseRun.
func (m *Manager) SetReleaser(f ReleaseFunc) { m.releaser.Store(&f) }

// TouchFunc tells whatever holds the run's sandbox for a server that it is still in use.
type TouchFunc func(ctx context.Context, runID, server string) error

// DefaultTouchEvery keeps a used sandbox well inside the manager's idle limit (15 minutes by
// default, 30 seconds under the live sandbox suite).
const DefaultTouchEvery = 10 * time.Second

// SetToucher sets the function Get calls, at most every TouchEvery per cached session, so the
// manager's idle reaper never destroys a sandbox that is being used. Errors are logged only: a
// missed touch at worst lets a sandbox be reaped, which the next call reports as unavailable.
func (m *Manager) SetToucher(f TouchFunc) { m.toucher.Store(&f) }

// touch reports the session behind e as in use if it has not been reported lately.
func (m *Manager) touch(runID, server string, e *entry) {
	p := m.toucher.Load()
	if p == nil || *p == nil {
		return
	}
	every := m.TouchEvery
	if every <= 0 {
		every = DefaultTouchEvery
	}
	now := time.Now().UnixNano()
	last := e.touched.Load()
	if now-last < every.Nanoseconds() || !e.touched.CompareAndSwap(last, now) {
		return
	}
	f := *p
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), touchTimeout)
		defer cancel()
		if err := f(ctx, runID, server); err != nil {
			slog.Warn("mcpclient: touch sandbox", "run", runID, "server", server, "err", err)
		}
	}()
}

const touchTimeout = 10 * time.Second

func (m *Manager) release(runID string) {
	p := m.releaser.Load()
	if p == nil || *p == nil {
		return
	}
	f := *p
	go func() {
		var err error
		for range 2 {
			ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
			err = f(ctx, runID)
			cancel()
			if err == nil {
				return
			}
		}
		slog.Error("mcpclient: release run sandboxes", "run", runID, "err", err)
	}()
}

const releaseTimeout = 30 * time.Second

// Open connects a new session for runID that the Manager does not track; the caller closes it.
func (m *Manager) Open(ctx context.Context, runID, server string) (*Session, error) {
	t, err := m.transport(ctx, runID, server)
	if err != nil {
		return nil, err
	}
	s := &Session{server: server}
	client := mcp.NewClient(&mcp.Implementation{Name: "warden-firewall", Version: "m2"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			s.changed.Store(true)
			if h := m.onChanged.Load(); h != nil && *h != nil {
				go (*h)(s)
			}
		},
	})
	cs, err := client.Connect(ctx, t, nil)
	if err != nil {
		return nil, fmt.Errorf("mcpclient: connect %s: %w", server, err)
	}
	s.cs = cs
	return s, nil
}

// Get returns the run's session to server, connecting on first use. Connecting happens
// outside the Manager lock, so one stalled server never blocks other runs or servers.
func (m *Manager) Get(ctx context.Context, runID, server string) (*Session, error) {
	if runID == "" {
		return nil, errors.New("mcpclient: empty run id")
	}
	k := key{runID, server}
	m.mu.Lock()
	if _, closed := m.closed[runID]; closed {
		m.mu.Unlock()
		return nil, ErrRunClosed
	}
	if e, ok := m.sessions[k]; ok {
		m.mu.Unlock()
		select {
		case <-e.ready:
			if e.err == nil {
				m.touch(runID, server, e)
			}
			return e.s, e.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	e := &entry{ready: make(chan struct{})}
	m.sessions[k] = e
	m.mu.Unlock()

	s, err := m.Open(ctx, runID, server)
	m.mu.Lock()
	lateClose := m.sessions[k] != e // CloseRun ran while connecting
	if err == nil {
		s.onDead = func(dead *Session) { m.evict(k, dead) }
		if lateClose {
			err = errors.New("mcpclient: run closed while connecting")
			_ = s.Close()
			s = nil
		}
	}
	e.s, e.err = s, err
	e.touched.Store(time.Now().UnixNano()) // the connect just used (or started) the sandbox
	if err != nil && m.sessions[k] == e {
		delete(m.sessions, k)
	}
	m.mu.Unlock()
	close(e.ready)
	if lateClose {
		// The sandbox may have been created after CloseRun's release ran: release again.
		m.release(runID)
	}
	return s, err
}

// evict drops and closes a session whose transport failed, so the next Get reconnects.
func (m *Manager) evict(k key, dead *Session) {
	m.mu.Lock()
	if e, ok := m.sessions[k]; ok && e.s == dead {
		delete(m.sessions, k)
	}
	m.mu.Unlock()
	_ = dead.Close()
}

// CloseRun closes every session the run opened and marks the run closed, so a call racing the
// close cannot reopen a session for it.
func (m *Manager) CloseRun(runID string) {
	m.mu.Lock()
	now := time.Now()
	for id, at := range m.closed {
		if now.Sub(at) > closedTTL {
			delete(m.closed, id)
		}
	}
	m.closed[runID] = now
	var closing []*entry
	for k, e := range m.sessions {
		if k.runID == runID {
			closing = append(closing, e)
			delete(m.sessions, k)
		}
	}
	m.mu.Unlock()
	m.release(runID)
	for _, e := range closing {
		select {
		case <-e.ready:
			if e.s != nil {
				_ = e.s.Close()
			}
		default: // still connecting: Get closes it when it finds itself evicted
		}
	}
}
