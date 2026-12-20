//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/testenv"
	"github.com/senaa07/warden/firewall/internal/values"
)

func TestValuesEndpoints(t *testing.T) {
	db := testenv.DB(t)
	s, err := values.New(db, testenv.S3Bucket(t, "warden-values"), "AfoYs3g1gdlE9xbodCKGLEmPZtly18xlSFkEhtnyD4M=")
	if err != nil {
		t.Fatal(err)
	}
	run, otherRun := testenv.Run(t, db), testenv.Run(t, db)
	var logs bytes.Buffer
	var denied string
	v := &Values{Store: s, Gate: stubGate{readerDenied: &denied}, Log: newTestLogger(&logs)}
	mux := http.NewServeMux()
	caller := "api"
	v.Register(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(auth.WithCaller(r.Context(), caller)))
		})
	})
	put := func(run string, l values.Label, content string) string {
		var id string
		if err := db.Tx(context.Background(), func(tx pgx.Tx) error {
			var err error
			id, err = s.Put(context.Background(), tx, values.NewValue{RunID: run, ProducerKind: "tool_output", ValueType: "text", Label: l, Content: []byte(content)})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	untrustedConf := put(run, values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfConfidential, Readers: []string{"alice", "bob"}}, "email body")
	trustedPub := put(run, values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}}, "query")
	foreign := put(otherRun, values.Label{Integrity: values.Trusted, Confidentiality: values.ConfPublic, Readers: []string{values.Public}}, "x")

	do := func(method, path string, body any) *httptest.ResponseRecorder {
		var rd *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		} else {
			rd = bytes.NewReader(nil)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, rd))
		return rec
	}
	code := func(rec *httptest.ResponseRecorder) string {
		var e struct{ Code string }
		_ = json.Unmarshal(rec.Body.Bytes(), &e)
		return e.Code
	}
	good := map[string]any{"parents": []string{untrustedConf, trustedPub}, "content": "1987-06-05", "value_type": "date", "producer_kind": "extractor", "run_id": run}

	rec := do("POST", "/v1/values/derive", good)
	if rec.Code != http.StatusCreated {
		t.Fatalf("derive: %d %s", rec.Code, rec.Body)
	}
	var m values.Meta
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.RunID != run || m.Label.Integrity != "untrusted" || m.Label.Confidentiality != "confidential" || !slices.Equal(m.Label.Readers, []string{"alice", "bob"}) {
		t.Fatalf("derived label %+v", m)
	}
	if m.ContentLen == nil || *m.ContentLen != int64(len("1987-06-05")) {
		t.Fatalf("derive content_len %v", m.ContentLen)
	}
	var view struct {
		ContentLen *int64 `json:"content_len"`
	}
	got := do("GET", "/v1/values/"+m.ID, nil)
	if err := json.Unmarshal(got.Body.Bytes(), &view); err != nil || view.ContentLen == nil || *view.ContentLen != 10 {
		t.Fatalf("get content_len %v %v %s", view.ContentLen, err, got.Body)
	}

	for _, k := range []string{"Label", "READERS", "label", "integrity", "confidentiality", "readers", "endorsed", "tags"} {
		b := map[string]any{}
		for kk, vv := range good {
			b[kk] = vv
		}
		b[k] = "trusted"
		if rec := do("POST", "/v1/values/derive", b); rec.Code != 400 || code(rec) != "LABEL_NOT_ALLOWED" {
			t.Fatalf("%s: %d %s", k, rec.Code, rec.Body)
		}
	}
	b := map[string]any{"parents": []string{trustedPub, foreign}, "content": "x", "value_type": "text", "producer_kind": "composed"}
	if rec := do("POST", "/v1/values/derive", b); rec.Code != 400 || code(rec) != "VALUE_NOT_FOUND" {
		t.Fatalf("foreign parent: %d %s", rec.Code, rec.Body)
	}
	noRun := map[string]any{"parents": []string{trustedPub}, "content": "x", "value_type": "text", "producer_kind": "extractor"}
	if rec := do("POST", "/v1/values/derive", noRun); rec.Code != 400 || code(rec) != "BAD_REQUEST" {
		t.Fatalf("extractor without run_id: %d %s", rec.Code, rec.Body)
	}
	// run binding: a run_id that is not the parents' run is refused, the right one is accepted
	bound := map[string]any{"parents": []string{trustedPub}, "content": "x", "value_type": "text", "producer_kind": "extractor", "run_id": otherRun}
	if rec := do("POST", "/v1/values/derive", bound); rec.Code != 400 || code(rec) != "VALUE_NOT_FOUND" {
		t.Fatalf("run_id mismatch: %d %s", rec.Code, rec.Body)
	}
	bound["run_id"] = run
	if rec := do("POST", "/v1/values/derive", bound); rec.Code != http.StatusCreated {
		t.Fatalf("run_id match: %d %s", rec.Code, rec.Body)
	}
	b["parents"] = []string{"v_nope"}
	if rec := do("POST", "/v1/values/derive", b); rec.Code != 400 || code(rec) != "VALUE_NOT_FOUND" {
		t.Fatalf("missing parent: %d %s", rec.Code, rec.Body)
	}
	b["parents"], b["producer_kind"] = []string{trustedPub}, "tool_output"
	if rec := do("POST", "/v1/values/derive", b); rec.Code != 400 || code(rec) != "BAD_REQUEST" {
		t.Fatalf("bad producer_kind: %d %s", rec.Code, rec.Body)
	}

	rec = do("GET", "/v1/values/"+m.ID, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"effective_label"`) || strings.Contains(rec.Body.String(), "1987-06-05") {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/v1/values/v_nope", nil); rec.Code != 404 || code(rec) != "VALUE_NOT_FOUND" {
		t.Fatalf("get missing: %d", rec.Code)
	}

	for _, q := range []string{"", "?purpose=", "?purpose=render"} {
		if rec := do("GET", "/v1/values/"+m.ID+"/content"+q, nil); rec.Code != 400 || code(rec) != "PURPOSE_REQUIRED" {
			t.Fatalf("content purpose %q: %d %s", q, rec.Code, rec.Body)
		}
	}
	if rec := do("GET", "/v1/values/"+m.ID+"/content?purpose=extract&run_id="+m.RunID, nil); rec.Code != 403 || code(rec) != "LLM_CONFIDENTIALITY_EXCEEDED" || strings.Contains(rec.Body.String(), "1987-06-05") {
		t.Fatalf("gate refusal: %d %s", rec.Code, rec.Body)
	}
	// extract, answer and control reads name the run that owns the value.
	if rec := do("GET", "/v1/values/"+m.ID+"/content?purpose=extract", nil); rec.Code != 400 {
		t.Fatalf("extract without run: %d", rec.Code)
	}
	if rec := do("GET", "/v1/values/"+m.ID+"/content?purpose=extract&run_id=run_other", nil); rec.Code != 400 || code(rec) != "VALUE_NOT_FOUND" {
		t.Fatalf("extract with another run: %d", rec.Code)
	}
	for _, p := range []string{"answer", "control"} {
		if rec := do("GET", "/v1/values/"+m.ID+"/content?purpose="+p, nil); rec.Code != 400 || code(rec) != "BAD_REQUEST" {
			t.Fatalf("%s without run_id: %d %s", p, rec.Code, rec.Body)
		}
		if rec := do("GET", "/v1/values/"+m.ID+"/content?purpose="+p+"&run_id="+otherRun, nil); rec.Code != 400 || code(rec) != "VALUE_NOT_FOUND" {
			t.Fatalf("%s foreign run: %d %s", p, rec.Code, rec.Body)
		}
	}
	if rec := do("GET", "/v1/values/"+m.ID+"/content?purpose=control&run_id="+run, nil); rec.Code != 200 || rec.Body.String() != "1987-06-05" {
		t.Fatalf("control: %d %s", rec.Code, rec.Body)
	}
	denied = m.ID
	if rec := do("GET", "/v1/values/"+m.ID+"/content?purpose=answer&run_id="+run, nil); rec.Code != 403 || code(rec) != "READER_DENIED" || strings.Contains(rec.Body.String(), "1987-06-05") {
		t.Fatalf("reader denied: %d %s", rec.Code, rec.Body)
	}
	denied = ""
	rec = do("GET", "/v1/values/"+m.ID+"/content?purpose=answer&run_id="+run, nil)
	if rec.Code != 200 || rec.Body.String() != "1987-06-05" {
		t.Fatalf("content: %d %s", rec.Code, rec.Body)
	}
	if l := logs.String(); !strings.Contains(l, "value content read") || !strings.Contains(l, m.ID) || !strings.Contains(l, run) || !strings.Contains(l, `"caller":"api"`) {
		t.Fatalf("content read not logged: %s", l)
	}
	if strings.Contains(rec.Body.String(), "sha256") || strings.Contains(do("GET", "/v1/values/"+m.ID, nil).Body.String(), "sha256") {
		t.Fatal("content digest exposed")
	}
	// purpose=view: the viewer header is required, the run is not, the gate decides.
	doAs := func(path, viewer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if viewer != "" {
			req.Header.Set(ViewerHeader, viewer)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	viewPath := "/v1/values/" + m.ID + "/content?purpose=view"
	if rec := doAs(viewPath, ""); rec.Code != 400 || code(rec) != "BAD_REQUEST" {
		t.Fatalf("view without viewer: %d %s", rec.Code, rec.Body)
	}
	if rec := doAs(viewPath, "stranger"); rec.Code != 403 || code(rec) != "READER_DENIED" || strings.Contains(rec.Body.String(), "1987-06-05") {
		t.Fatalf("view denied: %d %s", rec.Code, rec.Body)
	}
	if rec := doAs(viewPath, "alice"); rec.Code != 200 || rec.Body.String() != "1987-06-05" {
		t.Fatalf("view: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(logs.String(), `"viewer":"alice"`) {
		t.Fatalf("view read not logged with the viewer: %s", logs.String())
	}
	many := make([]string, maxParents+1)
	for i := range many {
		many[i] = untrustedConf + string(rune('a'+i%26)) + strings.Repeat("x", i/26)
	}
	if rec := do("POST", "/v1/values/derive", map[string]any{"parents": many, "content": "x", "value_type": "text", "producer_kind": "composed"}); rec.Code != 400 || code(rec) != "BAD_REQUEST" {
		t.Fatalf("too many parents: %d %s", rec.Code, rec.Body)
	}
	caller = "cli"
	if rec := do("POST", "/v1/values/derive", good); rec.Code != 403 {
		t.Fatalf("non-api derive: %d", rec.Code)
	}
	if rec := do("GET", "/v1/values/"+m.ID+"/content?purpose=answer&run_id="+run, nil); rec.Code != 403 {
		t.Fatalf("non-api content: %d", rec.Code)
	}
	if rec := doAs(viewPath, "alice"); rec.Code != 403 {
		t.Fatalf("non-api view: %d", rec.Code)
	}
	if rec := do("GET", "/v1/values/"+m.ID, nil); rec.Code != 200 {
		t.Fatalf("cli metadata read: %d", rec.Code)
	}
	caller = "egress"
	if rec := do("GET", "/v1/values/"+m.ID, nil); rec.Code != 403 {
		t.Fatalf("egress metadata read: %d", rec.Code)
	}
	caller = "cli"
	// Retention removed the content: 410 VALUE_EXPIRED, while the metadata stays readable.
	caller = "api"
	if _, err := db.Pool.Exec(context.Background(),
		`UPDATE "values" SET inline_content = NULL, content_expired_at = now(), expires_at = now() - interval '1 second' WHERE id = $1`, trustedPub); err != nil {
		t.Fatal(err)
	}
	if rec := do("GET", "/v1/values/"+trustedPub+"/content?purpose=answer&run_id="+run, nil); rec.Code != http.StatusGone || code(rec) != "VALUE_EXPIRED" {
		t.Fatalf("expired content: %d %s", rec.Code, rec.Body)
	}
	if rec := doAs("/v1/values/"+trustedPub+"/content?purpose=view", "alice"); rec.Code != http.StatusGone || code(rec) != "VALUE_EXPIRED" {
		t.Fatalf("expired view: %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/v1/values/"+trustedPub, nil); rec.Code != http.StatusOK {
		t.Fatalf("metadata after expiry: %d %s", rec.Code, rec.Body)
	}
}

func newTestLogger(w io.Writer) *slog.Logger { return slog.New(slog.NewJSONHandler(w, nil)) }

// stubGate refuses every extract read, like a bundle whose local cap is below the value.
type stubGate struct{ readerDenied *string }

// CheckViewerRead refuses the viewer "stranger" and allows anyone else.
func (g stubGate) CheckViewerRead(_ context.Context, _, viewer string) (string, error) {
	if viewer == "stranger" {
		return "READER_DENIED", nil
	}
	return "", nil
}

func (g stubGate) CheckContentUse(_ context.Context, id, purpose, _ string, _ bool) (string, error) {
	if purpose == "extract" {
		return "LLM_CONFIDENTIALITY_EXCEEDED", nil
	}
	if g.readerDenied != nil && id == *g.readerDenied {
		return "READER_DENIED", nil
	}
	return "", nil
}
