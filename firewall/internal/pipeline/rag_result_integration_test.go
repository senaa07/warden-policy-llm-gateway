//go:build integration

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/senaa07/warden/firewall/internal/values"
)

type ragEnv struct {
	*execEnv
	docs, chunks, groups []string
	call                 string // decided external rag.search call
	own                  string // a group whose only member is the run user: documents name groups, never people
}

func newRagEnv(t *testing.T) *ragEnv {
	t.Helper()
	x := &ragEnv{execEnv: newExecEnv(t, 5e9, false)}
	ctx := context.Background()
	// these tests count the run's values: drop the question value the harness adds
	if _, err := x.db.Pool.Exec(ctx, `WITH q AS (UPDATE runs SET query_value_id = NULL WHERE id = $1 RETURNING 1) DELETE FROM "values" WHERE run_id = $1 AND producer_kind = 'user_query'`, x.run); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := x.db.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	x.own = "group:own-" + x.name
	exec(`INSERT INTO principals (id, kind, name) VALUES ($1,'group','own')`, x.own)
	exec(`INSERT INTO group_members (group_id, member_id) VALUES ($1,$2)`, x.own, x.user)
	x.groups = append(x.groups, x.own)
	td := "td_" + x.name
	exec(`INSERT INTO tool_definitions (id, server_id, tool_name, version, description, input_schema, definition_sha256, risk)
		VALUES ($1,$2,'rag.search',1,'search','{}','\x00','low')`, td, x.name)
	x.call = "tc_" + x.name
	exec(`INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs, status, executor)
		VALUES ($1,$2,1,$3,'{}','decided','external')`, x.call, x.run, td)
	t.Cleanup(func() {
		ctx := context.Background()
		for _, q := range []string{
			`UPDATE runs SET query_value_id=NULL WHERE id=$1`,
			`UPDATE tool_calls SET output_value_id=NULL WHERE run_id=$1`,
			`DELETE FROM value_lineage WHERE child_id IN (SELECT id FROM "values" WHERE run_id=$1)`,
			`DELETE FROM "values" WHERE run_id=$1`,
			`DELETE FROM tool_calls WHERE run_id=$1`,
		} {
			if _, err := x.db.Pool.Exec(ctx, q, x.run); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
		x.db.Pool.Exec(ctx, `DELETE FROM chunks WHERE id = ANY($1)`, x.chunks)
		x.db.Pool.Exec(ctx, `DELETE FROM documents WHERE id = ANY($1)`, x.docs)
		x.db.Pool.Exec(ctx, `DELETE FROM group_members WHERE group_id = ANY($1)`, x.groups)
		x.db.Pool.Exec(ctx, `DELETE FROM principals WHERE id = ANY($1)`, x.groups)
	})
	return x
}

// chunk inserts a document with one chunk and returns the chunk id.
func (x *ragEnv) chunk(text, conf, integ string, readers []string, deleted bool) string {
	x.t.Helper()
	id := uuid.NewString()[:8]
	doc, ch := "doc_"+id, "ch_"+id
	del := "NULL"
	if deleted {
		del = "now()"
	}
	for _, s := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO documents (id, source, uri, title, confidentiality, readers, integrity, sha256, deleted_at)
			VALUES ($1,'wiki','wiki://` + id + `','Title ` + id + `',$2::conf_level,$3,$4::integrity_level,'\x00',` + del + `)`, []any{doc, conf, readers, integ}},
		{`INSERT INTO chunks (id, document_id, ordinal, content, embedding, confidentiality, readers, integrity)
			VALUES ($1,$2,0,$3,array_fill(0::real, ARRAY[768])::vector,$4::conf_level,$5,$6::integrity_level)`, []any{ch, doc, text, conf, readers, integ}},
	} {
		if _, err := x.db.Pool.Exec(context.Background(), s.sql, s.args...); err != nil {
			x.t.Fatal(err)
		}
	}
	x.docs, x.chunks = append(x.docs, doc), append(x.chunks, ch)
	return ch
}

func (x *ragEnv) post(ids ...string) (ResultOutcome, error) {
	return x.x.ResultChunks(context.Background(), x.call, x.token, ids)
}

func (x *ragEnv) valueCount() string {
	return x.q(`SELECT count(*)::text FROM "values" WHERE run_id=$1`, x.run)
}

// A rag result is labelled from its chunks (join, manifest lineage, empty, public).
func TestRagResultLabelsFromChunks(t *testing.T) {
	t.Run("labels_join", func(t *testing.T) {
		x := newRagEnv(t)
		c := x.chunk("secret plan", "confidential", "untrusted", []string{x.own}, false)
		// A caller cannot supply content or labels for rag.search: a plain result is refused.
		var re *ResultError
		if _, err := x.x.Result(context.Background(), x.call, x.token, "forged", false); !errors.As(err, &re) || re.Code != "CHUNKS_REQUIRED" {
			t.Fatalf("plain result: %v", err)
		}
		out, err := x.post(c)
		if err != nil || out.Status != "succeeded" || out.OutputValueID == "" {
			t.Fatalf("%+v %v", out, err)
		}
		var vid string
		var items []manifestItem
		b, _ := x.vals.Content(context.Background(), out.OutputValueID)
		if err := json.Unmarshal(b, &items); err != nil || len(items) != 1 {
			t.Fatalf("manifest %s %v", b, err)
		}
		vid = items[0].ValueID
		m, _ := x.vals.Meta(context.Background(), vid)
		l := m.Label
		if l.Confidentiality != "confidential" || l.Integrity != "untrusted" || !slices.Equal(l.Readers, []string{x.own}) || l.Endorsed {
			t.Fatalf("chunk label %+v", l)
		}
		if got, _ := x.vals.Content(context.Background(), vid); string(got) != "secret plan" {
			t.Fatalf("content %q", got)
		}
		if !strings.HasPrefix(items[0].Title, "Title ") || !strings.HasPrefix(items[0].URI, "wiki://") {
			t.Fatalf("%+v", items[0])
		}
		if !strings.Contains(m.ProducerRef, "#chunk:"+c) || !strings.Contains(m.ProducerRef, "#doc:") || m.ProducerKind != "tool_output" {
			t.Fatalf("producer %+v", m)
		}
		if got := x.q(`SELECT status || '/' || output_value_id FROM tool_calls WHERE id=$1`, x.call); got != "succeeded/"+out.OutputValueID {
			t.Fatal(got)
		}
		// Second post loses.
		if _, err := x.post(c); !errors.As(err, &re) || re.Status != 409 {
			t.Fatalf("second post: %v", err)
		}
	})
	t.Run("manifest_lineage", func(t *testing.T) {
		x := newRagEnv(t)
		a := x.chunk("alpha", "internal", "trusted", []string{x.own, "group:a"}, false)
		b := x.chunk("beta", "restricted", "untrusted", []string{x.own, "group:b"}, false)
		out, err := x.post(a, b, a) // duplicate ids collapse
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		m, _ := x.vals.Meta(ctx, out.OutputValueID)
		var items []manifestItem
		body, _ := x.vals.Content(ctx, out.OutputValueID)
		_ = json.Unmarshal(body, &items)
		if len(items) != 2 {
			t.Fatalf("%s", body)
		}
		got := slices.Clone(m.Parents)
		want := []string{items[0].ValueID, items[1].ValueID}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("parents %v want %v", got, want)
		}
		la, _ := x.vals.Meta(ctx, items[0].ValueID)
		lb, _ := x.vals.Meta(ctx, items[1].ValueID)
		j := values.Join(la.Label, lb.Label) // one of own or a, and one of own or b
		if m.Label.Confidentiality != "restricted" || m.Label.Integrity != "untrusted" || !slices.Equal(m.Label.Readers, j.Readers) ||
			!slices.Equal(m.Label.Readers, []string{"&group:a|" + x.own, "&group:b|" + x.own}) {
			t.Fatalf("manifest label %+v want %+v", m.Label, j)
		}
	})
	t.Run("empty", func(t *testing.T) {
		x := newRagEnv(t)
		out, err := x.post()
		if err != nil || out.OutputValueID == "" {
			t.Fatalf("%+v %v", out, err)
		}
		ctx := context.Background()
		m, _ := x.vals.Meta(ctx, out.OutputValueID)
		body, _ := x.vals.Content(ctx, out.OutputValueID)
		if string(body) != "[]" || m.Label.Confidentiality != "public" || m.Label.Integrity != "trusted" || !slices.Equal(m.Label.Readers, []string{"public"}) || len(m.Parents) != 0 {
			t.Fatalf("%s %+v", body, m)
		}
	})
	t.Run("public_chunk", func(t *testing.T) {
		x := newRagEnv(t)
		c := x.chunk("press kit", "public", "trusted", []string{"public"}, false)
		var re *ResultError
		x.q(`UPDATE principals SET disabled_at=now() WHERE id=$1 RETURNING id`, x.user)
		if _, err := x.post(c); !errors.As(err, &re) || re.Code != "CHUNK_NOT_READABLE" {
			t.Fatalf("disabled user: %v", err)
		}
		x.q(`UPDATE principals SET disabled_at=NULL WHERE id=$1 RETURNING id`, x.user)
		if out, err := x.post(c); err != nil || out.Status != "succeeded" {
			t.Fatalf("%+v %v", out, err)
		}
	})
}

// Unreadable, deleted or foreign chunks refuse the whole result.
func TestRagResultRefusals(t *testing.T) {
	t.Run("unreadable_chunk_refuses_all", func(t *testing.T) {
		x := newRagEnv(t)
		ok := x.chunk("mine", "internal", "trusted", []string{x.own}, false)
		other := x.chunk("hr only", "confidential", "trusted", []string{"group:hr-" + x.name}, false)
		var re *ResultError
		if _, err := x.post(ok, other); !errors.As(err, &re) || re.Status != 409 || re.Code != "CHUNK_NOT_READABLE" {
			t.Fatalf("%v", err)
		}
		if _, err := x.post(ok, "no-such-chunk"); !errors.As(err, &re) || re.Code != "CHUNK_NOT_READABLE" {
			t.Fatalf("missing: %v", err)
		}
		if x.valueCount() != "0" || x.q(`SELECT status FROM tool_calls WHERE id=$1`, x.call) != "decided" {
			t.Fatal("refused post left state behind")
		}
		// Group membership grants reading; a disabled group does not; a disabled user reads nothing.
		g := "group:hr-" + x.name
		for _, q := range []string{
			`INSERT INTO principals (id, kind, name) VALUES ('` + g + `','group','g')`,
			`INSERT INTO group_members (group_id, member_id) VALUES ('` + g + `','` + x.user + `')`,
		} {
			if _, err := x.db.Pool.Exec(context.Background(), q); err != nil {
				t.Fatal(err)
			}
		}
		x.groups = append(x.groups, g)
		x.q(`UPDATE principals SET disabled_at=now() WHERE id=$1 RETURNING id`, g)
		if _, err := x.post(ok, other); !errors.As(err, &re) || re.Code != "CHUNK_NOT_READABLE" {
			t.Fatalf("disabled group: %v", err)
		}
		x.q(`UPDATE principals SET disabled_at=NULL WHERE id=$1 RETURNING id`, g)
		x.q(`UPDATE principals SET disabled_at=now() WHERE id=$1 RETURNING id`, x.user)
		if _, err := x.post(ok); !errors.As(err, &re) || re.Code != "CHUNK_NOT_READABLE" {
			t.Fatalf("disabled user: %v", err)
		}
		x.q(`UPDATE principals SET disabled_at=NULL WHERE id=$1 RETURNING id`, x.user)
		if out, err := x.post(ok, other); err != nil || out.Status != "succeeded" {
			t.Fatalf("group reader: %+v %v", out, err)
		}
		if x.valueCount() != "3" {
			t.Fatalf("want 2 chunk values + manifest, got %s", x.valueCount())
		}
	})
	t.Run("deleted_chunk", func(t *testing.T) {
		x := newRagEnv(t)
		gone := x.chunk("old", "internal", "trusted", []string{x.own}, true)
		var re *ResultError
		if _, err := x.post(gone); !errors.As(err, &re) || re.Code != "CHUNK_NOT_READABLE" {
			t.Fatalf("%v", err)
		}
		if x.valueCount() != "0" {
			t.Fatal("value created")
		}
	})
	t.Run("chunks_on_other_tool", func(t *testing.T) {
		x := newExecEnv(t, 5e9, true)
		x.ext.Store(true)
		out := x.pipe.Decide(context.Background(), Request{RunID: x.run, Step: 1, Tool: x.tool("send_email"), Args: mailArgs(lit("alice@acme.test"), lit("b")), Executor: "external"}, x.token)
		if out.Status != StatusAllowed {
			t.Fatalf("%+v", out)
		}
		var re *ResultError
		if _, err := x.x.ResultChunks(context.Background(), out.ToolCallID, x.token, []string{"c1"}); !errors.As(err, &re) || re.Status != 400 || re.Code != "CHUNKS_NOT_ALLOWED" {
			t.Fatalf("%v", err)
		}
		if x.q(`SELECT status FROM tool_calls WHERE id=$1`, out.ToolCallID) != "decided" {
			t.Fatal("call consumed")
		}
	})
}
