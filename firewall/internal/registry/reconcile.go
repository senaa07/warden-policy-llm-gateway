package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/mcpclient"
)

type latestRow struct {
	id      string
	version int
	status  string
	hash    []byte
}

// reconcile applies live definitions to the registry. always=true records an observation per
// tool (Sync); otherwise only observations of changes are written (per-call checks).
func (r *Registry) reconcile(ctx context.Context, server string, defs []mcpclient.ToolDef, always bool) (SyncReport, error) {
	rep := SyncReport{Server: server}
	changed := false
	err := r.db.Tx(ctx, func(tx pgx.Tx) error {
		if err := r.ensureServer(ctx, tx, server); err != nil {
			return err
		}
		for _, d := range defs {
			res, err := r.reconcileTool(ctx, tx, server, d, always)
			if err != nil {
				return err
			}
			name := server + "." + d.Name
			switch res {
			case resInserted:
				rep.Inserted, changed = append(rep.Inserted, name), true
			case resQuarantined:
				rep.Quarantined, changed = append(rep.Quarantined, name), true
			case resUpdated:
				rep.Updated, changed = append(rep.Updated, name), true
			default:
				rep.Unchanged = append(rep.Unchanged, name)
			}
		}
		return nil
	})
	if err != nil {
		return SyncReport{}, err
	}
	if changed {
		r.publish(ctx, "sync:"+server)
	}
	return rep, nil
}

type result int

const (
	resUnchanged result = iota
	resInserted
	resQuarantined
	resUpdated
)

func (r *Registry) ensureServer(ctx context.Context, tx pgx.Tx, server string) error {
	profile, allow := SandboxProfile, []string{}
	if a, ok := r.anns[server]; ok && a.Profile != "" {
		profile = a.Profile
		allow = append(allow, a.EgressAllowlist...)
	}
	allowJSON, err := json.Marshal(allow)
	if err != nil {
		return err
	}
	// image_digest is written by `make images` only; sync never overwrites a pin.
	if _, err := tx.Exec(ctx, `
		INSERT INTO tool_servers (id, name, transport, image_digest, sandbox_profile_id, owner_id, egress_allowlist)
		VALUES ($1, $1, 'streamable_http', $2, $3, $4, $5)
		ON CONFLICT (id) DO UPDATE SET sandbox_profile_id = EXCLUDED.sandbox_profile_id,
		                               egress_allowlist = EXCLUDED.egress_allowlist`,
		server, ImageDigestUnpinned, profile, ServerOwner, allowJSON); err != nil {
		return fmt.Errorf("registry: ensure server %s: %w", server, err)
	}
	return nil
}

func (r *Registry) reconcileTool(ctx context.Context, tx pgx.Tx, server string, d mcpclient.ToolDef, always bool) (result, error) {
	name := server + "." + d.Name
	hash, err := DefinitionHash(d.Name, d.Description, d.InputSchema, d.OutputSchema)
	if err != nil {
		return 0, err
	}
	// Serialize concurrent reconciles of the same tool: FOR UPDATE on the latest row alone would
	// not see a version inserted while this transaction waited.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, server+"/"+name); err != nil {
		return 0, fmt.Errorf("registry: lock %s: %w", name, err)
	}
	var cur latestRow
	err = tx.QueryRow(ctx, `
		SELECT id, version, status::text, definition_sha256 FROM tool_definitions
		WHERE server_id=$1 AND tool_name=$2 ORDER BY version DESC LIMIT 1 FOR UPDATE`, server, name).
		Scan(&cur.id, &cur.version, &cur.status, &cur.hash)
	exists := err == nil
	if err != nil && err != pgx.ErrNoRows {
		return 0, fmt.Errorf("registry: lookup %s: %w", name, err)
	}
	matches := !exists || bytes.Equal(cur.hash, hash)
	if always || !matches {
		raw, err := json.Marshal(d)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO tool_definition_observations (server_id, tool_name, observed_sha256, raw_definition, matches_pin)
			VALUES ($1,$2,$3,$4,$5)`, server, name, hash, raw, matches); err != nil {
			return 0, fmt.Errorf("registry: observation %s: %w", name, err)
		}
	}
	// A matching hash is not enough: the annotation's security settings (risk, output label, sinks)
	// are not part of the hash, so a change there must reach the registry too (sync only).
	var drift *settingsDrift
	if matches && exists && always {
		if drift, err = r.settingsDrift(ctx, tx, server, d, cur.id); err != nil {
			return 0, err
		}
	}
	if matches && exists && drift == nil {
		return resUnchanged, nil
	}
	if drift != nil && cur.status == "pending_review" {
		// Nobody approved it yet: rewrite in place, there is nothing to re-review.
		if err := r.rewriteSettings(ctx, tx, server, d, cur.id); err != nil {
			return 0, err
		}
		return resUpdated, nil
	}
	if drift != nil && cur.status != "approved" {
		return resUnchanged, nil // retired or quarantined: not live, nothing to move
	}
	version := 1
	res := resInserted
	if exists {
		version = cur.version + 1
		newStatus := "retired" // superseded pending_review row
		if cur.status == "approved" {
			newStatus, res = "quarantined", resQuarantined
		}
		if cur.status == "approved" || cur.status == "pending_review" {
			if _, err := tx.Exec(ctx, `UPDATE tool_definitions SET status=$2 WHERE id=$1`, cur.id, newStatus); err != nil {
				return 0, fmt.Errorf("registry: supersede %s: %w", name, err)
			}
		}
	}
	if err := r.insertDefinition(ctx, tx, server, name, version, d, hash); err != nil {
		return 0, err
	}
	if res == resQuarantined {
		m := map[string]any{
			"tool": name, "old_version": cur.version, "new_version": version,
			"old_sha256": fmt.Sprintf("%x", cur.hash), "new_sha256": fmt.Sprintf("%x", hash),
		}
		if drift != nil { // same definition, changed security settings
			m["reason"], m["old_settings"], m["new_settings"] = "annotation_settings_changed", drift.old, drift.new
		}
		details, _ := json.Marshal(m)
		if _, err := tx.Exec(ctx, `
			INSERT INTO security_events (kind, severity, tool_server_id, details)
			VALUES ('rug_pull','high',$1,$2)`, server, details); err != nil {
			return 0, fmt.Errorf("registry: security event %s: %w", name, err)
		}
	}
	return res, nil
}

func (r *Registry) insertDefinition(ctx context.Context, tx pgx.Tx, server, name string, version int, d mcpclient.ToolDef, hash []byte) error {
	risk, conf, sinks := r.settingsOf(server, d.Name)
	var out any
	if len(d.OutputSchema) > 0 {
		out = d.OutputSchema
	}
	id := newID()
	if _, err := tx.Exec(ctx, `
		INSERT INTO tool_definitions (id, server_id, tool_name, version, description, input_schema, output_schema,
		                              definition_sha256, risk, output_confidentiality, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending_review')`,
		id, server, name, version, d.Description, d.InputSchema, out, hash, risk, conf); err != nil {
		return fmt.Errorf("registry: insert %s v%d: %w", name, version, err)
	}
	return insertSinks(ctx, tx, id, name, sinks)
}

func insertSinks(ctx context.Context, tx pgx.Tx, id, name string, sinks []SinkAnnotation) error {
	for _, s := range sinks {
		var req any
		if s.RequiresIntegrity != "" {
			req = s.RequiresIntegrity
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO tool_sinks (tool_definition_id, param_path, sink_kind, requires_integrity)
			VALUES ($1,$2,$3,$4)`, id, s.Param, s.Kind, req); err != nil {
			return fmt.Errorf("registry: sink %s.%s: %w", name, s.Param, err)
		}
	}
	return nil
}

// settings is everything an annotation contributes to a tool definition row.
type settings struct {
	Risk            string           `json:"risk"`
	Confidentiality string           `json:"output_confidentiality"`
	Sinks           []SinkAnnotation `json:"sinks"`
}

type settingsDrift struct{ old, new settings }

// settingsOf is the annotation's settings for a tool (the defaults for an unannotated one).
func (r *Registry) settingsOf(server, tool string) (risk, conf string, sinks []SinkAnnotation) {
	risk, conf = "high", "internal"
	if a, ok := r.anns[server]; ok {
		risk = a.DefaultRisk
		if t, ok := a.Tools[tool]; ok {
			risk, conf, sinks = t.Risk, t.Output.Confidentiality, t.Sinks
		}
	}
	return risk, conf, sinks
}

type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// sinksOf reads a definition's sinks, ordered by parameter.
func sinksOf(ctx context.Context, q queryer, id string) ([]SinkAnnotation, error) {
	rows, err := q.Query(ctx, `
		SELECT param_path, sink_kind, COALESCE(requires_integrity::text, '')
		FROM tool_sinks WHERE tool_definition_id=$1 ORDER BY param_path`, id)
	if err != nil {
		return nil, fmt.Errorf("registry: sinks of %s: %w", id, err)
	}
	defer rows.Close()
	out := []SinkAnnotation{}
	for rows.Next() {
		var s SinkAnnotation
		if err := rows.Scan(&s.Param, &s.Kind, &s.RequiresIntegrity); err != nil {
			return nil, fmt.Errorf("registry: sinks of %s: %w", id, err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// settingsDrift compares the annotation's settings with those stored for definition id.
func (r *Registry) settingsDrift(ctx context.Context, tx pgx.Tx, server string, d mcpclient.ToolDef, id string) (*settingsDrift, error) {
	var old settings
	if err := tx.QueryRow(ctx, `SELECT risk::text, output_confidentiality::text FROM tool_definitions WHERE id=$1`, id).
		Scan(&old.Risk, &old.Confidentiality); err != nil {
		return nil, fmt.Errorf("registry: settings of %s: %w", id, err)
	}
	var err error
	if old.Sinks, err = sinksOf(ctx, tx, id); err != nil {
		return nil, err
	}
	risk, conf, sinks := r.settingsOf(server, d.Name)
	want := settings{Risk: risk, Confidentiality: conf, Sinks: append([]SinkAnnotation{}, sinks...)}
	sort.Slice(want.Sinks, func(i, j int) bool { return want.Sinks[i].Param < want.Sinks[j].Param })
	if reflect.DeepEqual(old, want) {
		return nil, nil
	}
	return &settingsDrift{old: old, new: want}, nil
}

// rewriteSettings overwrites the settings of a pending_review definition in place.
func (r *Registry) rewriteSettings(ctx context.Context, tx pgx.Tx, server string, d mcpclient.ToolDef, id string) error {
	risk, conf, sinks := r.settingsOf(server, d.Name)
	name := server + "." + d.Name
	if _, err := tx.Exec(ctx, `UPDATE tool_definitions SET risk=$2, output_confidentiality=$3 WHERE id=$1`, id, risk, conf); err != nil {
		return fmt.Errorf("registry: update %s: %w", name, err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM tool_sinks WHERE tool_definition_id=$1`, id); err != nil {
		return fmt.Errorf("registry: clear sinks %s: %w", name, err)
	}
	return insertSinks(ctx, tx, id, name, sinks)
}
