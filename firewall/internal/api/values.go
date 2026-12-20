package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/senaa07/warden/firewall/internal/auth"
	"github.com/senaa07/warden/firewall/internal/httpx"
	"github.com/senaa07/warden/firewall/internal/values"
)

const (
	maxDeriveBody = 8 << 20
	maxParents    = 64
)

// Values serves the /v1/values routes (design 6.1).
type Values struct {
	Store *values.Store
	// Gate decides whether content may be read for a purpose (LLM confidentiality caps). It returns
	// a non-empty deny code to refuse; an error fails closed. Required.
	Gate ContentGate
	Log  *slog.Logger
}

// ContentGate is the pipeline's LLM confidentiality gate (pipeline.Pipeline.CheckContentUse).
type ContentGate interface {
	CheckContentUse(ctx context.Context, valueID, purpose, runID string, declared bool) (denyCode string, err error)
	// CheckViewerRead gates purpose=view: the viewer must be an enabled user who is a reader.
	CheckViewerRead(ctx context.Context, valueID, viewer string) (denyCode string, err error)
}

// ViewerHeader names the user a purpose=view read is for. Like X-Warden-Principal it is trusted
// only because the sole caller allowed on the route is the api service (checked in content), and
// the api sets it from the logged-in session, never from a request.
const ViewerHeader = "X-Warden-Viewer"

// Register mounts the routes on mux, wrapped by auth (service-token middleware).
func (v *Values) Register(mux *http.ServeMux, auth func(http.Handler) http.Handler) {
	mux.Handle("POST /v1/values/derive", auth(http.HandlerFunc(v.derive)))
	mux.Handle("GET /v1/values/{id}", auth(http.HandlerFunc(v.get)))
	mux.Handle("GET /v1/values/{id}/content", auth(http.HandlerFunc(v.content)))
}

func (v *Values) logger() *slog.Logger {
	if v.Log != nil {
		return v.Log
	}
	return slog.Default()
}

// labelFields are body keys a caller must never send: labels come only from the lineage join.
var labelFields = []string{"label", "integrity", "confidentiality", "readers", "endorsed", "endorsed_by", "tags"}

var (
	deriveKinds = []string{"extractor", "composed"}
	valueTypes  = []string{"text", "email_address", "date", "number", "json", "file"}
)

type deriveRequest struct {
	Parents      []string `json:"parents"`
	RunID        string   `json:"run_id"` // optional: when set, every parent must belong to this run
	Content      *string  `json:"content"`
	ValueType    string   `json:"value_type"`
	ProducerKind string   `json:"producer_kind"`
}

func (v *Values) unavailable(w http.ResponseWriter, op string, err error) {
	v.logger().Error("value store failure", "op", op, "err", err)
	httpx.WriteError(w, http.StatusServiceUnavailable, "VALUE_STORE_UNAVAILABLE", "value store unavailable")
}

func (v *Values) derive(w http.ResponseWriter, r *http.Request) {
	if caller := auth.Caller(r.Context()); caller != "api" {
		v.logger().Warn("value derive denied", "caller", caller)
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the api service may derive values")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDeriveBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			httpx.WriteError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "request body too large")
			return
		}
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "request body unreadable")
		return
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be a JSON object")
		return
	}
	for k := range keys {
		if slices.ContainsFunc(labelFields, func(f string) bool { return strings.EqualFold(f, k) }) {
			httpx.WriteError(w, http.StatusBadRequest, "LABEL_NOT_ALLOWED", "labels are computed by the firewall and cannot be set")
			return
		}
	}
	var req deriveRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid body: "+err.Error())
		return
	}
	if req.Content == nil || len(req.Parents) == 0 || !slices.Contains(valueTypes, req.ValueType) ||
		!slices.Contains(deriveKinds, req.ProducerKind) {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST",
			"parents (non-empty), content, value_type and producer_kind (extractor|composed) are required")
		return
	}
	if req.ProducerKind == "extractor" && req.RunID == "" {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "run_id is required for producer_kind extractor")
		return
	}
	req.Parents = slices.Compact(slices.Sorted(slices.Values(req.Parents)))
	if len(req.Parents) > maxParents {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "too many parents")
		return
	}
	ctx := r.Context()
	var runID string
	labels := make([]values.Label, 0, len(req.Parents))
	for _, p := range req.Parents {
		m, err := v.Store.Meta(ctx, p)
		if errors.Is(err, values.ErrNotFound) {
			httpx.WriteError(w, http.StatusBadRequest, "VALUE_NOT_FOUND", "parent value not found")
			return
		}
		if err != nil {
			v.unavailable(w, "derive meta", err)
			return
		}
		if runID == "" {
			runID = m.RunID
		} else if m.RunID != runID {
			httpx.WriteError(w, http.StatusBadRequest, "VALUE_NOT_FOUND", "parents must all belong to the same run")
			return
		}
		l, err := v.Store.Effective(ctx, p)
		if err != nil {
			v.unavailable(w, "derive effective", err)
			return
		}
		labels = append(labels, l)
	}
	if req.RunID != "" && req.RunID != runID {
		httpx.WriteError(w, http.StatusBadRequest, "VALUE_NOT_FOUND", "parents must all belong to the same run")
		return
	}
	joined, err := v.Store.JoinLabels(ctx, nil, labels...)
	if err != nil {
		v.unavailable(w, "derive join", err)
		return
	}
	nv := values.NewValue{
		RunID: runID, ProducerKind: req.ProducerKind, Label: joined,
		ValueType: req.ValueType, Content: []byte(*req.Content), Parents: req.Parents,
	}
	nv.Label.Endorsed = false
	id, err := v.Store.Create(ctx, nv)
	switch {
	case err == nil:
	case errors.Is(err, values.ErrParentNotFound):
		httpx.WriteError(w, http.StatusBadRequest, "VALUE_NOT_FOUND", "parents must all belong to the same run")
		return
	default:
		v.unavailable(w, "derive put", err)
		return
	}
	m, err := v.Store.Meta(ctx, id)
	if err != nil {
		v.unavailable(w, "derive readback", err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, m)
}

type valueView struct {
	values.Meta
	Effective values.Label `json:"effective_label"`
}

func (v *Values) get(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Labels and lineage are metadata, but only the api service (and the operator cli) need them.
	if caller := auth.Caller(r.Context()); caller != "api" && caller != "cli" {
		v.logger().Warn("value metadata read denied", "caller", caller, "value_id", id)
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the api service and the cli may read value metadata")
		return
	}
	m, err := v.Store.Meta(r.Context(), id)
	if errors.Is(err, values.ErrNotFound) {
		httpx.WriteError(w, http.StatusNotFound, "VALUE_NOT_FOUND", "value not found")
		return
	}
	if err != nil {
		v.unavailable(w, "get meta", err)
		return
	}
	eff, err := v.Store.Effective(r.Context(), id)
	if err != nil {
		v.unavailable(w, "get effective", err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, valueView{Meta: m, Effective: eff})
}

func (v *Values) content(w http.ResponseWriter, r *http.Request) {
	id, caller := r.PathValue("id"), auth.Caller(r.Context())
	if caller != "api" {
		v.logger().Warn("value content read denied", "caller", caller, "value_id", id)
		httpx.WriteError(w, http.StatusForbidden, "FORBIDDEN", "only the api service may read value content")
		return
	}
	m, err := v.Store.Meta(r.Context(), id)
	if errors.Is(err, values.ErrNotFound) {
		httpx.WriteError(w, http.StatusNotFound, "VALUE_NOT_FOUND", "value not found")
		return
	}
	if err != nil {
		v.unavailable(w, "content meta", err)
		return
	}
	purpose := r.URL.Query().Get("purpose")
	if purpose != "extract" && purpose != "answer" && purpose != "control" && purpose != "view" {
		httpx.WriteError(w, http.StatusBadRequest, "PURPOSE_REQUIRED", "purpose must be extract (text goes to an LLM), answer (user-facing render), control (executor structural read) or view (reveal to a logged-in viewer)")
		return
	}
	// answer and control reads are on behalf of a run's user: the run must be named and own the value.
	runID := r.URL.Query().Get("run_id")
	viewer := r.Header.Get(ViewerHeader)
	if purpose == "view" && viewer == "" {
		httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "purpose view needs the "+ViewerHeader+" header")
		return
	}
	if purpose == "answer" || purpose == "control" || purpose == "extract" {
		if runID == "" {
			httpx.WriteError(w, http.StatusBadRequest, "BAD_REQUEST", "run_id is required for purpose extract, answer and control")
			return
		}
		if runID != m.RunID {
			httpx.WriteError(w, http.StatusBadRequest, "VALUE_NOT_FOUND", "value does not belong to this run")
			return
		}
	}
	if v.Gate == nil {
		v.unavailable(w, "content gate", errors.New("no content gate configured"))
		return
	}
	// declared: the api says the validated plan declares this extract step restricted. Any other
	// value than "true" is a plain read, and only extract reads can use it.
	declared := purpose == "extract" && r.URL.Query().Get("declared") == "true"
	var deny string
	if purpose == "view" {
		// No run ownership check: the api only asks for values of a run the session user may see.
		deny, err = v.Gate.CheckViewerRead(r.Context(), id, viewer)
	} else {
		deny, err = v.Gate.CheckContentUse(r.Context(), id, purpose, runID, declared)
	}
	if err != nil {
		v.unavailable(w, "content gate", err)
		return
	}
	if deny != "" {
		v.logger().Warn("value content read refused", "caller", caller, "value_id", id, "run_id", m.RunID, "purpose", purpose, "code", deny)
		msg := "this value may not be read for an LLM"
		if deny == "READER_DENIED" {
			msg = "the reader is not allowed to see this value"
		}
		httpx.WriteError(w, http.StatusForbidden, deny, msg)
		return
	}
	// Log before returning content so every read is recorded even if the write to the client fails.
	v.logger().Info("value content read", "caller", caller, "value_id", id, "run_id", m.RunID, "purpose", purpose, "viewer", viewer, "declared", declared)
	b, err := v.Store.Content(r.Context(), id)
	switch {
	case err == nil:
	case errors.Is(err, values.ErrExpired):
		httpx.WriteError(w, http.StatusGone, "VALUE_EXPIRED", "value content expired and was removed by retention")
		return
	case errors.Is(err, values.ErrNotFound):
		httpx.WriteError(w, http.StatusNotFound, "VALUE_NOT_FOUND", "value content missing")
		return
	case errors.Is(err, values.ErrCorrupt):
		v.logger().Error("value content failed authentication", "value_id", id, "run_id", m.RunID, "err", err)
		httpx.WriteError(w, http.StatusInternalServerError, "VALUE_CORRUPT", "stored content failed integrity check")
		return
	default:
		v.unavailable(w, "content", err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(b); err != nil { //nolint:gosec // G705: served as octet-stream with nosniff, never rendered as HTML
		v.logger().Warn("value content write failed", "value_id", id, "err", err)
	}
}
