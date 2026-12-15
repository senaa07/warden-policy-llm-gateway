// Package mcpclient holds the firewall's MCP sessions to tool servers: one session per
// (run, server), tools/list with pagination, and tools/call carrying _meta.
package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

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
	Structured any
}

// TransportFunc builds the transport for one new connection to a tool server.
type TransportFunc func(ctx context.Context, server string) (mcp.Transport, error)

// HTTPTransport dials streamable-HTTP endpoints by server name.
func HTTPTransport(urls map[string]string) TransportFunc {
	return func(_ context.Context, server string) (mcp.Transport, error) {
		u, ok := urls[server]
		if !ok {
			return nil, fmt.Errorf("mcpclient: unknown tool server %q", server)
		}
		return &mcp.StreamableClientTransport{Endpoint: u}, nil
	}
}

// Session is a connected MCP client session to one tool server.
type Session struct {
	server  string
	cs      *mcp.ClientSession
	changed atomic.Bool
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
			return nil, fmt.Errorf("mcpclient: tools/list %s: %w", s.server, err)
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
		return nil, fmt.Errorf("mcpclient: tools/call %s.%s: %w", s.server, name, err)
	}
	var texts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			texts = append(texts, tc.Text)
		}
	}
	return &CallResult{IsError: res.IsError, Text: strings.Join(texts, "\n"), Structured: res.StructuredContent}, nil
}

type key struct{ runID, server string }

// Manager opens and caches sessions per (run, server).
type Manager struct {
	transport TransportFunc
	// OnListChanged, if set, is called (in its own goroutine) when a session receives
	// notifications/tools/list_changed.
	OnListChanged func(*Session)

	mu       sync.Mutex
	sessions map[key]*Session
}

// NewManager returns a Manager that connects through transport.
func NewManager(transport TransportFunc) *Manager {
	return &Manager{transport: transport, sessions: map[key]*Session{}}
}

// Open connects a new session that the Manager does not track; the caller closes it.
func (m *Manager) Open(ctx context.Context, server string) (*Session, error) {
	t, err := m.transport(ctx, server)
	if err != nil {
		return nil, err
	}
	s := &Session{server: server}
	client := mcp.NewClient(&mcp.Implementation{Name: "warden-firewall", Version: "m2"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			s.changed.Store(true)
			if h := m.OnListChanged; h != nil {
				go h(s)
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

// Get returns the run's session to server, connecting on first use.
func (m *Manager) Get(ctx context.Context, runID, server string) (*Session, error) {
	if runID == "" {
		return nil, errors.New("mcpclient: empty run id")
	}
	k := key{runID, server}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[k]; ok {
		return s, nil
	}
	s, err := m.Open(ctx, server)
	if err != nil {
		return nil, err
	}
	m.sessions[k] = s
	return s, nil
}

// CloseRun closes every session the run opened.
func (m *Manager) CloseRun(runID string) {
	m.mu.Lock()
	var closing []*Session
	for k, s := range m.sessions {
		if k.runID == runID {
			closing = append(closing, s)
			delete(m.sessions, k)
		}
	}
	m.mu.Unlock()
	for _, s := range closing {
		_ = s.Close()
	}
}
