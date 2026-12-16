//go:build integration

package pipeline

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// litGateway is the scripted classifier gateway of the integration tests. Unless a test installs
// a script, every text is "public". Nothing here reaches Ollama or Claude.
type litGateway struct {
	srv *httptest.Server
	mu  sync.Mutex
	// script returns the model's answer for a text; status != 0 makes the gateway fail with it.
	script func(text string) (conf string, tags []string, reason string, status int)
	calls  []string
}

func newLitGateway(t testing.TB) *litGateway {
	g := &litGateway{}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(b, &req)
		user := ""
		if len(req.Messages) == 2 {
			user = strings.TrimSuffix(strings.TrimPrefix(req.Messages[1].Content, "<<<LITERAL\n"), "\nLITERAL>>>")
		}
		g.mu.Lock()
		g.calls = append(g.calls, user)
		script := g.script
		g.mu.Unlock()
		conf, tags, reason, status := "public", []string(nil), "scripted", 0
		if script != nil {
			conf, tags, reason, status = script(user)
		}
		if status != 0 {
			http.Error(w, `{"code":"SCRIPTED","message":"scripted failure"}`, status)
			return
		}
		content, _ := json.Marshal(map[string]any{"confidentiality": conf, "tags": append([]string{}, tags...), "reason": reason})
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": string(content)}}}})
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *litGateway) setScript(f func(string) (string, []string, string, int)) {
	g.mu.Lock()
	g.script = f
	g.mu.Unlock()
}

func (g *litGateway) callCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.calls)
}
