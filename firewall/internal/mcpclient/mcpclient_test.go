package mcpclient

import (
	"context"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type in struct {
	Msg string `json:"msg"`
}

func testServer() *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: "echo", Description: "e"},
		func(_ context.Context, _ *mcp.CallToolRequest, a in) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: a.Msg}}}, nil, nil
		})
	return srv
}

func memTransport(srv *mcp.Server, stall map[string]chan struct{}) TransportFunc {
	return func(ctx context.Context, _, server string) (mcp.Transport, error) {
		if ch, ok := stall[server]; ok {
			select {
			case <-ch:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		ct, st := mcp.NewInMemoryTransports()
		if _, err := srv.Connect(ctx, st, nil); err != nil {
			return nil, err
		}
		return ct, nil
	}
}

func TestGetDoesNotBlockOnStalledServer(t *testing.T) {
	release := make(chan struct{})
	m := NewManager(memTransport(testServer(), map[string]chan struct{}{"slow": release}))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _, _ = m.Get(ctx, "r1", "slow") }()
	time.Sleep(50 * time.Millisecond)
	done := make(chan error, 1)
	go func() { _, err := m.Get(ctx, "r2", "fast"); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Get for another run/server blocked behind a stalled connect")
	}
	close(release)
	m.CloseRun("r1")
	m.CloseRun("r2")
}

func TestGetCachesAndEvictsOnTransportError(t *testing.T) {
	ctx := context.Background()
	m := NewManager(memTransport(testServer(), nil))
	s1, err := m.Get(ctx, "r", "srv")
	if err != nil {
		t.Fatal(err)
	}
	if s2, _ := m.Get(ctx, "r", "srv"); s2 != s1 {
		t.Fatal("session must be cached per (run, server)")
	}
	if _, err := s1.ListTools(ctx); err != nil {
		t.Fatal(err)
	}
	_ = s1.cs.Close() // simulate a dead connection
	if _, err := s1.ListTools(ctx); err == nil {
		t.Fatal("want error on closed session")
	}
	s3, err := m.Get(ctx, "r", "srv")
	if err != nil || s3 == s1 {
		t.Fatalf("dead session must be evicted and replaced: %v", err)
	}
	if _, err := s3.ListTools(ctx); err != nil {
		t.Fatal(err)
	}
	m.CloseRun("r")
}

func TestToolErrorDoesNotEvict(t *testing.T) {
	ctx := context.Background()
	m := NewManager(memTransport(testServer(), nil))
	s, _ := m.Get(ctx, "r", "srv")
	if _, err := s.CallTool(ctx, "no-such-tool", nil, nil); err == nil {
		t.Fatal("want error")
	}
	if s2, _ := m.Get(ctx, "r", "srv"); s2 != s {
		t.Fatal("protocol-level error must not evict the session")
	}
	m.CloseRun("r")
}

func TestUnknownServer(t *testing.T) {
	m := NewManager(HTTPTransport(map[string]string{}))
	if _, err := m.Get(context.Background(), "r", "nope"); err == nil {
		t.Fatal("want error")
	}
}
