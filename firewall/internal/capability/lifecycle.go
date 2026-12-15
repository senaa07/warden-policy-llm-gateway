package capability

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/values"
)

// Lifecycle errors; handlers map them to HTTP statuses.
var (
	ErrRunNotFound     = errors.New("capability: run not found")
	ErrRunMismatch     = errors.New("capability: run does not belong to this agent and user")
	ErrRunNotRunning   = errors.New("capability: run is not running")
	ErrAgentSuspended  = errors.New("capability: agent is suspended")
	ErrAlreadyStarted  = errors.New("capability: run already started")
	ErrNoPolicy        = errors.New("capability: run's policy bundle has no tools or limits")
	ErrAgentNotFound   = errors.New("capability: agent not found")
	ErrInvalidArgument = errors.New("capability: invalid argument")
)

// SessionCloser closes a run's MCP sessions (mcpclient.Manager).
type SessionCloser interface{ CloseRun(runID string) }

// Runs implements run start/end and the kill switch on top of a Service.
type Runs struct {
	*Service
	DB       *store.DB
	Values   *values.Store
	Sessions SessionCloser
}

// StartResult is what POST /v1/runs/{id}/start returns.
type StartResult struct {
	Capability   string `json:"capability"`
	QueryValueID string `json:"query_value_id"`
}

// Start mints the run's capability token from its policy bundle, stores the trusted query value
// and links it to the run, all in one transaction. Nothing is persisted on any failure.
func (r *Runs) Start(ctx context.Context, runID, agentID, userID, query string) (StartResult, error) {
	if runID == "" || agentID == "" || userID == "" || query == "" {
		return StartResult{}, fmt.Errorf("%w: run, agent, user and query are required", ErrInvalidArgument)
	}
	var res StartResult
	err := r.DB.Tx(ctx, func(tx pgx.Tx) error {
		var dbAgent, dbUser, status string
		var queryValue *string
		var sha []byte
		var suspended bool
		err := tx.QueryRow(ctx, `
			SELECT r.agent_id, r.user_id, r.status::text, r.query_value_id, r.policy_bundle_sha, a.suspended_at IS NOT NULL
			FROM runs r JOIN agents a ON a.id = r.agent_id WHERE r.id = $1 FOR UPDATE OF r`, runID).
			Scan(&dbAgent, &dbUser, &status, &queryValue, &sha, &suspended)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrRunNotFound
		case err != nil:
			return fmt.Errorf("capability: load run: %w", err)
		case dbAgent != agentID || dbUser != userID:
			return ErrRunMismatch
		case suspended:
			return ErrAgentSuspended
		case status != "running":
			return ErrRunNotRunning
		case queryValue != nil:
			return ErrAlreadyStarted
		}
		claims, err := r.claimsFromBundle(ctx, tx, sha)
		if err != nil {
			return err
		}
		claims.RunID, claims.AgentID, claims.UserID = runID, agentID, userID
		token, claims, err := r.Mint(claims)
		if err != nil {
			return err
		}
		qid, err := r.Values.Put(ctx, tx, values.NewValue{
			RunID: runID, ProducerKind: "user_query", ValueType: "text", Content: []byte(query),
			Label: values.Label{Integrity: values.Trusted, Confidentiality: values.ConfInternal, Readers: []string{userID}},
		})
		if err != nil {
			return fmt.Errorf("capability: store query: %w", err)
		}
		cj, err := json.Marshal(claims)
		if err != nil {
			return fmt.Errorf("capability: marshal claims: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO capability_tokens (jti, run_id, agent_id, claims, issued_at, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6)`,
			claims.ID, runID, agentID, cj, claims.IssuedAt.Time, claims.ExpiresAt.Time); err != nil {
			return fmt.Errorf("capability: insert token: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE runs SET query_value_id = $2 WHERE id = $1`, runID, qid); err != nil {
			return fmt.Errorf("capability: link query value: %w", err)
		}
		res = StartResult{Capability: token, QueryValueID: qid}
		return nil
	})
	if err != nil {
		return StartResult{}, err
	}
	return res, nil
}

// claimsFromBundle derives tools, constraints and limits from the bundle the run was created
// under (runs.policy_bundle_sha). A bundle without limits or tools fails closed.
func (r *Runs) claimsFromBundle(ctx context.Context, tx pgx.Tx, sha []byte) (Claims, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT data_json FROM policy_bundles WHERE sha256 = $1
		ORDER BY activated_at DESC NULLS LAST, created_at DESC LIMIT 1`, sha).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return Claims{}, fmt.Errorf("%w: bundle not found", ErrNoPolicy)
	}
	if err != nil {
		return Claims{}, fmt.Errorf("capability: load bundle: %w", err)
	}
	var data struct {
		RiskTiers   map[string][]string `json:"risk_tiers"`
		Constraints map[string]any      `json:"constraints"`
		Limits      struct {
			MaxToolCalls *int     `json:"max_tool_calls_per_run"`
			MaxCostUSD   *float64 `json:"max_cost_usd_per_run"`
		} `json:"limits"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return Claims{}, fmt.Errorf("capability: bundle data: %w", err)
	}
	var tools []string
	for _, names := range data.RiskTiers {
		tools = append(tools, names...)
	}
	slices.Sort(tools)
	tools = slices.Compact(tools)
	if len(tools) == 0 || data.Limits.MaxToolCalls == nil || *data.Limits.MaxToolCalls <= 0 || data.Limits.MaxCostUSD == nil {
		return Claims{}, ErrNoPolicy
	}
	if data.Constraints == nil {
		data.Constraints = map[string]any{}
	}
	return Claims{
		Tools: tools, Constraints: data.Constraints,
		MaxToolCalls: *data.Limits.MaxToolCalls, MaxCostUSD: *data.Limits.MaxCostUSD,
		BundleSHA: fmt.Sprintf("%x", sha),
	}, nil
}

// End revokes the run's tokens (reason run_end), closes its MCP sessions and is idempotent.
func (r *Runs) End(ctx context.Context, runID string) error {
	var exists bool
	if err := r.DB.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM runs WHERE id = $1)`, runID).Scan(&exists); err != nil {
		return fmt.Errorf("capability: load run: %w", err)
	}
	if !exists {
		return ErrRunNotFound
	}
	jtis, err := r.liveRunJTIs(ctx, runID)
	if err != nil {
		return err
	}
	if err := r.Revoke(ctx, jtis); err != nil {
		return err
	}
	if _, err := r.DB.Pool.Exec(ctx, `
		UPDATE capability_tokens SET revoked_at = now(), revoked_reason = 'run_end'
		WHERE run_id = $1 AND revoked_at IS NULL`, runID); err != nil {
		return fmt.Errorf("capability: mark revoked: %w", err)
	}
	r.Sessions.CloseRun(runID)
	return nil
}

// RevokeResult summarizes a kill switch activation.
type RevokeResult struct {
	RevokedJTIs int      `json:"revoked_jtis"`
	Runs        []string `json:"runs"`
}

// RevokeAgent is the kill switch: every unexpired, unrevoked token of the agent goes into the
// Redis revocation set first (so the next call fails at S1), then the database is updated, the
// agent is suspended, a kill_switch security event is written and the affected runs' MCP
// sessions are closed. Safe to retry after a partial failure.
func (r *Runs) RevokeAgent(ctx context.Context, agentID, principal string) (RevokeResult, error) {
	var exists bool
	if err := r.DB.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM agents WHERE id = $1)`, agentID).Scan(&exists); err != nil {
		return RevokeResult{}, fmt.Errorf("capability: load agent: %w", err)
	}
	if !exists {
		return RevokeResult{}, ErrAgentNotFound
	}
	rows, err := r.DB.Pool.Query(ctx, `
		SELECT jti, run_id FROM capability_tokens
		WHERE agent_id = $1 AND revoked_at IS NULL AND expires_at > now()`, agentID)
	if err != nil {
		return RevokeResult{}, fmt.Errorf("capability: list tokens: %w", err)
	}
	var jtis, runs []string
	for rows.Next() {
		var jti, run string
		if err := rows.Scan(&jti, &run); err != nil {
			rows.Close()
			return RevokeResult{}, fmt.Errorf("capability: list tokens: %w", err)
		}
		jtis = append(jtis, jti)
		runs = append(runs, run)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return RevokeResult{}, fmt.Errorf("capability: list tokens: %w", err)
	}
	slices.Sort(runs)
	runs = slices.Compact(runs)
	if runs == nil {
		runs = []string{}
	}
	if err := r.Revoke(ctx, jtis); err != nil {
		return RevokeResult{}, err
	}
	details, err := json.Marshal(map[string]any{"agent_id": agentID, "revoked_jtis": len(jtis), "runs": runs, "by": principal})
	if err != nil {
		return RevokeResult{}, fmt.Errorf("capability: event details: %w", err)
	}
	err = r.DB.Tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE capability_tokens SET revoked_at = now(), revoked_reason = 'kill_switch'
			WHERE jti = ANY($1) AND revoked_at IS NULL`, jtis); err != nil {
			return fmt.Errorf("capability: mark revoked: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE agents SET suspended_at = COALESCE(suspended_at, now()) WHERE id = $1`, agentID); err != nil {
			return fmt.Errorf("capability: suspend agent: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO security_events (kind, severity, details) VALUES ('kill_switch', 'critical', $1)`, details); err != nil {
			return fmt.Errorf("capability: security event: %w", err)
		}
		return nil
	})
	if err != nil {
		return RevokeResult{}, err
	}
	for _, run := range runs {
		r.Sessions.CloseRun(run)
	}
	return RevokeResult{RevokedJTIs: len(jtis), Runs: runs}, nil
}

func (r *Runs) liveRunJTIs(ctx context.Context, runID string) ([]string, error) {
	rows, err := r.DB.Pool.Query(ctx, `SELECT jti FROM capability_tokens WHERE revoked_at IS NULL AND run_id = $1`, runID)
	if err != nil {
		return nil, fmt.Errorf("capability: list tokens: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var j string
		if err := rows.Scan(&j); err != nil {
			return nil, fmt.Errorf("capability: list tokens: %w", err)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
