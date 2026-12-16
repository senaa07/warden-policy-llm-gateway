package sandbox

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/store"
)

// PG is the Store over the warden_sandboxmgr database role.
type PG struct{ DB *store.DB }

const rowCols = `id, profile_id, container_id, image_digest, run_id, server, network, proxy_secret_hash`

func scanRows(rows pgx.Rows) ([]Row, error) {
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.ID, &r.ProfileID, &r.ContainerID, &r.ImageDigest, &r.RunID, &r.Server, &r.Network, &r.SecretHash); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Server implements Store.
func (p PG) Server(ctx context.Context, server string) (ServerInfo, bool, error) {
	var si ServerInfo
	err := p.DB.Pool.QueryRow(ctx, `
		SELECT s.image_digest, f.id, f.runtime, f.cpu_millicores, f.memory_mb, f.pids_limit, f.timeout_ms,
		       f.network_mode, f.readonly_rootfs, f.per_call
		FROM tool_servers s JOIN sandbox_profiles f ON f.id = s.sandbox_profile_id
		WHERE s.name = $1`, server).Scan(&si.ImageDigest, &si.Profile.ID, &si.Profile.Runtime,
		&si.Profile.CPUMillicores, &si.Profile.MemoryMB, &si.Profile.PidsLimit, &si.Profile.TimeoutMS,
		&si.Profile.NetworkMode, &si.Profile.ReadonlyRootfs, &si.Profile.PerCall)
	if errors.Is(err, pgx.ErrNoRows) {
		return ServerInfo{}, false, nil
	}
	return si, err == nil, err
}

// Open implements Store.
func (p PG) Open(ctx context.Context, run, server string) (*Row, error) {
	rows, err := p.DB.Pool.Query(ctx, `SELECT `+rowCols+` FROM sandbox_executions
		WHERE run_id = $1 AND server = $2 AND ended_at IS NULL ORDER BY started_at DESC LIMIT 1`, run, server)
	if err != nil {
		return nil, err
	}
	rs, err := scanRows(rows)
	if err != nil || len(rs) == 0 {
		return nil, err
	}
	return &rs[0], nil
}

func (p PG) query(ctx context.Context, where string, args ...any) ([]Row, error) {
	rows, err := p.DB.Pool.Query(ctx, `SELECT `+rowCols+` FROM sandbox_executions WHERE ended_at IS NULL AND run_id IS NOT NULL AND server IS NOT NULL `+where, args...)
	if err != nil {
		return nil, err
	}
	return scanRows(rows)
}

// OpenByRun implements Store.
func (p PG) OpenByRun(ctx context.Context, run string) ([]Row, error) {
	return p.query(ctx, `AND run_id = $1`, run)
}

// OpenAll implements Store.
func (p PG) OpenAll(ctx context.Context) ([]Row, error) { return p.query(ctx, ``) }

// Idle implements Store.
func (p PG) Idle(ctx context.Context, d time.Duration) ([]Row, error) {
	return p.query(ctx, `AND last_used_at < now() - make_interval(secs => $1)`, d.Seconds())
}

// ProfileRuntimes implements Store.
func (p PG) ProfileRuntimes(ctx context.Context) ([]string, error) {
	rows, err := p.DB.Pool.Query(ctx, `SELECT DISTINCT runtime FROM sandbox_profiles WHERE id IN ('tool-readonly','tool-egress','code-exec')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// IsIdle implements Store.
func (p PG) IsIdle(ctx context.Context, id string, d time.Duration) (bool, error) {
	var idle bool
	err := p.DB.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sandbox_executions
		WHERE id = $1 AND ended_at IS NULL AND last_used_at < now() - make_interval(secs => $2))`, id, d.Seconds()).Scan(&idle)
	return idle, err
}

// TouchRun implements Store.
func (p PG) TouchRun(ctx context.Context, run, server string) error {
	_, err := p.DB.Pool.Exec(ctx, `UPDATE sandbox_executions SET last_used_at = now()
		WHERE run_id = $1 AND server = $2 AND ended_at IS NULL`, run, server)
	return err
}

// Insert implements Store.
func (p PG) Insert(ctx context.Context, r Row) error {
	_, err := p.DB.Pool.Exec(ctx, `
		INSERT INTO sandbox_executions (id, profile_id, container_id, image_digest, started_at, last_used_at, run_id, server, network, proxy_secret_hash)
		VALUES ($1,$2,$3,$4, now(), now(), $5,$6,$7,$8)`,
		r.ID, r.ProfileID, r.ContainerID, r.ImageDigest, r.RunID, r.Server, r.Network, r.SecretHash)
	return err
}

// Touch implements Store.
func (p PG) Touch(ctx context.Context, id string) error {
	_, err := p.DB.Pool.Exec(ctx, `UPDATE sandbox_executions SET last_used_at = now() WHERE id = $1`, id)
	return err
}

// Close implements Store.
func (p PG) Close(ctx context.Context, id, killedReason string) error {
	_, err := p.DB.Pool.Exec(ctx, `UPDATE sandbox_executions SET ended_at = now(), killed_reason = NULLIF($2,'') WHERE id = $1 AND ended_at IS NULL`, id, killedReason)
	return err
}

// ExecStart implements Store. server and network stay NULL: the row is not a tool-server sandbox.
func (p PG) ExecStart(ctx context.Context, r Row) error {
	_, err := p.DB.Pool.Exec(ctx, `
		INSERT INTO sandbox_executions (id, profile_id, container_id, image_digest, started_at, last_used_at, run_id)
		VALUES ($1,$2,$3,$4, now(), now(), $5)`, r.ID, r.ProfileID, r.ContainerID, r.ImageDigest, r.RunID)
	return err
}

// ExecEnd implements Store.
func (p PG) ExecEnd(ctx context.Context, id string, exitCode int, killedReason string) error {
	_, err := p.DB.Pool.Exec(ctx, `UPDATE sandbox_executions SET ended_at = now(), exit_code = $2, killed_reason = NULLIF($3,'')
		WHERE id = $1 AND ended_at IS NULL`, id, exitCode, killedReason)
	return err
}

// CloseOpenExecs implements Store.
func (p PG) CloseOpenExecs(ctx context.Context) error {
	_, err := p.DB.Pool.Exec(ctx, `UPDATE sandbox_executions SET ended_at = now(), killed_reason = 'policy'
		WHERE server IS NULL AND run_id IS NOT NULL AND tool_call_id IS NULL AND ended_at IS NULL`)
	return err
}
