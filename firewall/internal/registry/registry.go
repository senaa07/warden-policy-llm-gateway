// Package registry is the tool registry: annotations, definition pinning, rug-pull
// quarantine and the approved-definition pin cache (spec FR-01, design 6.5).
package registry

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"

	"github.com/senaa07/warden/firewall/internal/mcpclient"
	"github.com/senaa07/warden/firewall/internal/store"
)

// Channel is the Redis pub/sub channel that signals registry changes.
const Channel = "warden:registry"

const (
	// ImageDigestUnpinned stays until M4 sandboxes pin images.
	ImageDigestUnpinned = "unpinned:m2"
	// SandboxProfile is seeded by the m2 migration.
	SandboxProfile = "tool-default"
	// ServerOwner owns registered servers (seeded security principal).
	ServerOwner = "sec"
)

// Errors returned to the decision pipeline.
var (
	ErrDefinitionChanged = errors.New("TOOL_DEFINITION_CHANGED: live tool definition differs from the approved pin")
	ErrNotApproved       = errors.New("TOOL_NOT_APPROVED: tool has no approved definition")
	ErrPinMismatch       = errors.New("tool definition changed since it was reviewed")
	ErrNotPending        = errors.New("tool definition is not pending_review")
)

// Lister is the part of an MCP session the registry needs.
type Lister interface {
	Server() string
	ListTools(ctx context.Context) ([]mcpclient.ToolDef, error)
}

// Definition is a stored tool definition row.
type Definition struct {
	ID           string           `json:"id"`
	Server       string           `json:"server"`
	ToolName     string           `json:"tool_name"`
	Version      int              `json:"version"`
	Description  string           `json:"description"`
	InputSchema  json.RawMessage  `json:"input_schema"`
	Hash         []byte           `json:"-"`
	HashHex      string           `json:"definition_sha256"`
	Risk         string           `json:"risk"`
	Confidential string           `json:"output_confidentiality"`
	Status       string           `json:"status"`
	ApprovedBy   *string          `json:"approved_by,omitempty"`
	Sinks        []SinkAnnotation `json:"sinks"` // filled by List only
	// Annotation is the canonical annotation block the definition was reviewed with; AnnotationHash is
	// its sha256 (nil on rows from before the column existed).
	Annotation        json.RawMessage `json:"annotation,omitempty"`
	AnnotationHash    []byte          `json:"-"`
	AnnotationHashHex string          `json:"annotation_sha256,omitempty"`
}

// SyncReport lists what a sync did, as registry tool names.
type SyncReport struct {
	Server      string   `json:"server"`
	Inserted    []string `json:"inserted"`
	Unchanged   []string `json:"unchanged"`
	Quarantined []string `json:"quarantined"`
	// Updated are pending_review tools whose annotation settings (risk, output label, sinks) changed
	// and were rewritten in place.
	Updated []string `json:"updated"`
}

// Registry owns the tool tables and the pin cache.
type Registry struct {
	db   *store.DB
	rdb  *redis.Client
	mgr  *mcpclient.Manager
	anns map[string]*ServerAnnotation
	log  *slog.Logger

	loaded      atomic.Bool
	mu          sync.RWMutex
	pins        map[string]*Definition // tool_name -> approved row
	quarantined map[string]bool        // tool_name has a quarantined row
}

// New builds a Registry. Call LoadPins before use.
func New(db *store.DB, rdb *redis.Client, mgr *mcpclient.Manager, anns map[string]*ServerAnnotation, log *slog.Logger) *Registry {
	r := &Registry{db: db, rdb: rdb, mgr: mgr, anns: anns, log: log,
		pins: map[string]*Definition{}, quarantined: map[string]bool{}}
	if mgr != nil {
		// A list_changed notification re-checks the whole server immediately (quarantine and
		// rug_pull event happen even if no call follows).
		mgr.SetOnListChanged(func(s *mcpclient.Session) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := r.CheckServer(ctx, s); err != nil {
				r.log.Error("registry list_changed re-check", "server", s.Server(), "err", err)
			}
		})
	}
	return r
}

// Ready reports whether the pin cache has been loaded at least once (/readyz input).
func (r *Registry) Ready() bool { return r.loaded.Load() }

// Run loads the pin cache with retry until it succeeds, then follows Channel until ctx ends.
func (r *Registry) Run(ctx context.Context) {
	for delay := 500 * time.Millisecond; ; delay = min(delay*2, 10*time.Second) {
		err := r.EnsureServers(ctx)
		if err == nil {
			err = r.LoadPins(ctx)
		}
		if err == nil {
			break
		}
		r.log.Warn("registry pin cache not loaded; all tools denied until it is", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
	r.Listen(ctx)
}

// Annotations returns the loaded annotations.
func (r *Registry) Annotations() map[string]*ServerAnnotation { return r.anns }

// Servers lists annotated server names.
func (r *Registry) Servers() []string {
	out := make([]string, 0, len(r.anns))
	for k := range r.anns {
		out = append(out, k)
	}
	return out
}

// Pinned returns the approved definition for a registry tool name (cache).
func (r *Registry) Pinned(toolName string) (*Definition, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.pins[toolName]
	return d, ok
}

// LoadPins refreshes the pin cache from Postgres.
func (r *Registry) LoadPins(ctx context.Context) error {
	rows, err := r.db.Pool.Query(ctx, `
		SELECT id, server_id, tool_name, version, description, input_schema, definition_sha256,
		       risk::text, output_confidentiality::text, status::text, approved_by, annotation, annotation_sha256
		FROM tool_definitions WHERE status IN ('approved','quarantined')`)
	if err != nil {
		return fmt.Errorf("registry: load pins: %w", err)
	}
	defer rows.Close()
	pins := map[string]*Definition{}
	quar := map[string]bool{}
	for rows.Next() {
		d, err := scanDef(rows)
		if err != nil {
			return err
		}
		if d.Status == "approved" {
			pins[d.ToolName] = d
		} else {
			quar[d.ToolName] = true
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("registry: load pins: %w", err)
	}
	r.mu.Lock()
	r.pins, r.quarantined = pins, quar
	r.mu.Unlock()
	r.loaded.Store(true)
	return nil
}

// Listen reloads the pin cache on every Channel message until ctx ends.
func (r *Registry) Listen(ctx context.Context) {
	sub := r.rdb.Subscribe(ctx, Channel)
	defer func() { _ = sub.Close() }()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-sub.Channel():
			if !ok {
				return
			}
			if err := r.LoadPins(ctx); err != nil {
				r.log.Error("registry pin reload", "err", err)
			}
		}
	}
}

func scanDef(row pgx.Row) (*Definition, error) {
	var d Definition
	if err := row.Scan(&d.ID, &d.Server, &d.ToolName, &d.Version, &d.Description, &d.InputSchema, &d.Hash,
		&d.Risk, &d.Confidential, &d.Status, &d.ApprovedBy, &d.Annotation, &d.AnnotationHash); err != nil {
		return nil, fmt.Errorf("registry: scan definition: %w", err)
	}
	d.HashHex = fmt.Sprintf("%x", d.Hash)
	if d.AnnotationHash != nil {
		d.AnnotationHashHex = fmt.Sprintf("%x", d.AnnotationHash)
	}
	return &d, nil
}

// List returns every definition row, optionally for one server.
func (r *Registry) List(ctx context.Context, server string) ([]*Definition, error) {
	rows, err := r.db.Pool.Query(ctx, `
		SELECT id, server_id, tool_name, version, description, input_schema, definition_sha256,
		       risk::text, output_confidentiality::text, status::text, approved_by, annotation, annotation_sha256
		FROM tool_definitions WHERE ($1 = '' OR server_id = $1) ORDER BY tool_name, version`, server)
	if err != nil {
		return nil, fmt.Errorf("registry: list: %w", err)
	}
	defer rows.Close()
	var out []*Definition
	for rows.Next() {
		d, err := scanDef(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, d := range out {
		if d.Sinks, err = sinksOf(ctx, r.db.Pool, d.ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *Registry) publish(ctx context.Context, msg string) {
	if err := r.rdb.Publish(ctx, Channel, msg).Err(); err != nil {
		r.log.Error("registry publish", "err", err)
	}
	// Refresh locally even if Redis pub/sub is unreachable.
	if err := r.LoadPins(ctx); err != nil {
		r.log.Error("registry pin reload", "err", err)
	}
}

// Sync opens a session to server, lists its tools and reconciles them with the registry.
func (r *Registry) Sync(ctx context.Context, server string) (SyncReport, error) {
	if _, ok := r.anns[server]; !ok {
		return SyncReport{}, fmt.Errorf("registry: server %q has no annotations", server)
	}
	if err := r.CheckAnnotations(ctx); err != nil {
		return SyncReport{}, err
	}
	// The manager starts a sandbox only for a registered server: register it before listing.
	if err := r.db.Tx(ctx, func(tx pgx.Tx) error { return r.ensureServer(ctx, tx, server) }); err != nil {
		return SyncReport{}, err
	}
	if a := r.anns[server]; a.Executor == ExecutorPyexec {
		// No MCP server to list: the annotation's definition is the source.
		defs, err := StaticLister{A: a}.ListTools(ctx)
		if err != nil {
			return SyncReport{}, err
		}
		return r.reconcile(ctx, server, defs, true)
	}
	// A sandboxed server is listed through a throwaway run: its sandbox is released after.
	syncRun := "sync-" + uuid.NewString()
	defer r.mgr.CloseRun(syncRun)
	sess, err := r.mgr.Open(ctx, syncRun, server)
	if err != nil {
		return SyncReport{}, err
	}
	defer func() { _ = sess.Close() }()
	defs, err := sess.ListTools(ctx)
	if err != nil {
		return SyncReport{}, err
	}
	return r.reconcile(ctx, server, defs, true)
}

// CheckLive re-lists tools on the live session and returns ErrDefinitionChanged if toolName
// (a registry name, <server>.<tool>) no longer matches its approved pin. Any difference is
// recorded (observation, quarantine, rug_pull event) before returning. Fails closed.
func (r *Registry) CheckLive(ctx context.Context, sess Lister, toolName string) error {
	server := sess.Server()
	defs, err := sess.ListTools(ctx) // always a real round-trip; the client errors on TTL caching
	if err != nil {
		return fmt.Errorf("registry: live tools/list: %w", err)
	}
	var live *mcpclient.ToolDef
	for i := range defs {
		if server+"."+defs[i].Name == toolName {
			live = &defs[i]
		}
	}
	var liveHash []byte
	if live != nil {
		if liveHash, err = DefinitionHash(live.Name, live.Description, live.InputSchema, live.OutputSchema); err != nil {
			return err
		}
	}
	matchesPin := func() bool {
		pin, ok := r.Pinned(toolName)
		return ok && liveHash != nil && bytes.Equal(liveHash, pin.Hash)
	}
	// The annotation the pipeline reads (output labels, executor, ...) must be the reviewed one: a
	// changed annotation never takes effect before a sync has put it through review.
	if pin, ok := r.Pinned(toolName); ok && pin.AnnotationHash != nil {
		tool := strings.TrimPrefix(toolName, server+".")
		cur, err := r.AnnotationHash(server, tool)
		if err != nil {
			return err
		}
		if !bytes.Equal(cur, pin.AnnotationHash) {
			return ErrDefinitionChanged
		}
	}
	// Fast path: live definition equals the cached pin; nothing to write.
	if matchesPin() {
		return nil
	}
	if _, err := r.reconcile(ctx, server, defs, false); err != nil {
		return err
	}
	_, approved := r.Pinned(toolName)
	r.mu.RLock()
	wasQuarantined := r.quarantined[toolName]
	r.mu.RUnlock()
	switch {
	case matchesPin():
		return nil
	case approved, wasQuarantined:
		return ErrDefinitionChanged
	default:
		return ErrNotApproved
	}
}

// CheckServer re-lists the session's server and reconciles every tool (list_changed handler).
func (r *Registry) CheckServer(ctx context.Context, sess Lister) error {
	defs, err := sess.ListTools(ctx)
	if err != nil {
		return fmt.Errorf("registry: live tools/list: %w", err)
	}
	_, err = r.reconcile(ctx, sess.Server(), defs, false)
	return err
}

// Approve moves a pending_review definition to approved.
func (r *Registry) Approve(ctx context.Context, defID, principal string) error {
	err := r.db.Tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE tool_definitions SET status='approved', approved_by=$2, approved_at=now()
			WHERE id=$1 AND status='pending_review'`, defID, principal)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: %s", ErrNotPending, defID)
		}
		return nil
	})
	if err != nil {
		return err
	}
	r.publish(ctx, "approved:"+defID)
	return nil
}

// ApprovePinned approves defID only if its definition and annotation hashes are the ones the
// reviewer saw (the diff): a definition or annotation that changed since is ErrPinMismatch and
// stays pending. An empty annotationHex pins a row that has no annotation hash (older rows).
func (r *Registry) ApprovePinned(ctx context.Context, defID, principal, defHex, annHex string) error {
	defHash, err := hex.DecodeString(defHex)
	if err != nil || len(defHash) == 0 {
		return fmt.Errorf("%w: unreadable definition hash", ErrPinMismatch)
	}
	var annHash []byte
	if annHex != "" {
		if annHash, err = hex.DecodeString(annHex); err != nil {
			return fmt.Errorf("%w: unreadable annotation hash", ErrPinMismatch)
		}
	}
	err = r.db.Tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE tool_definitions SET status='approved', approved_by=$2, approved_at=now()
			WHERE id=$1 AND status='pending_review' AND definition_sha256=$3
			  AND annotation_sha256 IS NOT DISTINCT FROM $4`, defID, principal, defHash, annHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		var status string
		if err := tx.QueryRow(ctx, `SELECT status::text FROM tool_definitions WHERE id=$1`, defID).Scan(&status); err != nil || status != "pending_review" {
			return fmt.Errorf("%w: %s", ErrNotPending, defID)
		}
		return fmt.Errorf("%w: %s", ErrPinMismatch, defID)
	})
	if err != nil {
		return err
	}
	r.publish(ctx, "approved:"+defID)
	return nil
}

func newID() string { return "tdef_" + uuid.NewString() }
