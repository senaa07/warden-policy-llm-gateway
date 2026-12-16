package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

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
	if matches && exists {
		return resUnchanged, nil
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
		details, _ := json.Marshal(map[string]any{
			"tool": name, "old_version": cur.version, "new_version": version,
			"old_sha256": fmt.Sprintf("%x", cur.hash), "new_sha256": fmt.Sprintf("%x", hash),
		})
		if _, err := tx.Exec(ctx, `
			INSERT INTO security_events (kind, severity, tool_server_id, details)
			VALUES ('rug_pull','high',$1,$2)`, server, details); err != nil {
			return 0, fmt.Errorf("registry: security event %s: %w", name, err)
		}
	}
	return res, nil
}

func (r *Registry) insertDefinition(ctx context.Context, tx pgx.Tx, server, name string, version int, d mcpclient.ToolDef, hash []byte) error {
	risk, conf := "high", "internal"
	var sinks []SinkAnnotation
	if a, ok := r.anns[server]; ok {
		risk = a.DefaultRisk
		if t, ok := a.Tools[d.Name]; ok {
			risk, conf, sinks = t.Risk, t.Output.Confidentiality, t.Sinks
		}
	}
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
