package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/canon"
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
	ErrRunEnded        = errors.New("capability: run has ended")
	ErrRunKilled       = errors.New("capability: the agent's kill switch fired after this run started")
	ErrApprovalExpired = errors.New("capability: the run has no live approval (none pending or approved and unused, or it expired)")
	ErrBundleChanged   = errors.New("capability: run was created under a policy bundle that is no longer the agent's active bundle")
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
//
// Consequences of the user-confirmed design (for the ADR):
//   - Start is single-use per run. A lost response means the token is unrecoverable, so the api
//     must create a new run rather than retry start.
//   - Tokens live 15 minutes and there is no refresh, so a run longer than that loses its
//     capability (fail closed).
//   - A run is pinned to the bundle recorded in runs.policy_bundle_sha: activating a new bundle
//     mid-run never changes a started run. Start itself refuses (BUNDLE_CHANGED) when that bundle
//     is no longer the agent's active one, so a stale run cannot be started with looser claims.
//
// Locking: the run row is locked FOR UPDATE and the agent row FOR SHARE, and suspension is
// re-read under that lock. RevokeAgent updates the agent row first, so it either waits for an
// in-flight Start and then sees (and revokes) its token, or Start sees the suspension.
func (r *Runs) Start(ctx context.Context, runID, agentID, userID, query string) (StartResult, error) {
	if runID == "" || agentID == "" || userID == "" || query == "" {
		return StartResult{}, fmt.Errorf("%w: run, agent, user and query are required", ErrInvalidArgument)
	}
	var res StartResult
	err := r.DB.Tx(ctx, func(tx pgx.Tx) error {
		var dbAgent, dbUser, status string
		var queryValue *string
		var sha []byte
		var endedAt *time.Time
		err := tx.QueryRow(ctx, `
			SELECT agent_id, user_id, status::text, query_value_id, policy_bundle_sha, ended_at
			FROM runs WHERE id = $1 FOR UPDATE`, runID).
			Scan(&dbAgent, &dbUser, &status, &queryValue, &sha, &endedAt)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrRunNotFound
		case err != nil:
			return fmt.Errorf("capability: load run: %w", err)
		case dbAgent != agentID || dbUser != userID:
			return ErrRunMismatch
		}
		var suspended bool
		var bundleID string
		if err := tx.QueryRow(ctx, `SELECT suspended_at IS NOT NULL, policy_bundle_id FROM agents WHERE id = $1 FOR SHARE`,
			agentID).Scan(&suspended, &bundleID); err != nil {
			return fmt.Errorf("capability: load agent: %w", err)
		}
		switch {
		case suspended:
			return ErrAgentSuspended
		case endedAt != nil:
			return ErrRunEnded // End on a never-started run: it can never start afterwards
		case status != "running":
			return ErrRunNotRunning
		case queryValue != nil:
			return ErrAlreadyStarted
		}
		claims, err := r.claimsFromBundle(ctx, tx, bundleID, sha)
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

// claimsFromBundle derives tools, constraints and limits from the agent's bundle row, which must
// be the bundle the run was created under (sha equals runs.policy_bundle_sha). A bundle without
// limits or tools fails closed.
func (r *Runs) claimsFromBundle(ctx context.Context, tx pgx.Tx, bundleID string, sha []byte) (Claims, error) {
	var raw, active []byte
	err := tx.QueryRow(ctx, `SELECT data_json, sha256 FROM policy_bundles WHERE id = $1`, bundleID).Scan(&raw, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return Claims{}, fmt.Errorf("%w: bundle not found", ErrNoPolicy)
	}
	if err != nil {
		return Claims{}, fmt.Errorf("capability: load bundle: %w", err)
	}
	if !bytes.Equal(active, sha) {
		return Claims{}, ErrBundleChanged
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

// End revokes the run's tokens (reason run_end), closes its MCP sessions and is idempotent. The
// run row is locked so a concurrent Start either finishes first (and is revoked here) or runs
// after End. End sets runs.ended_at, so a Start after End (even on a never-started run) is
// refused with ErrRunEnded (409 RUN_ENDED).
func (r *Runs) End(ctx context.Context, runID string) error {
	err := r.DB.Tx(ctx, func(tx pgx.Tx) error {
		var locked string
		switch err := tx.QueryRow(ctx, `SELECT id FROM runs WHERE id = $1 FOR UPDATE`, runID).Scan(&locked); {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrRunNotFound
		case err != nil:
			return fmt.Errorf("capability: load run: %w", err)
		}
		// ended_at is the marker that stops a later Start of a run that never started.
		if _, err := tx.Exec(ctx, `UPDATE runs SET ended_at = COALESCE(ended_at, now()) WHERE id = $1`, runID); err != nil {
			return fmt.Errorf("capability: mark ended: %w", err)
		}
		_, err := r.revokeRunTokens(ctx, tx, runID, "run_end")
		return err
	})
	if err != nil {
		return err
	}
	r.Sessions.CloseRun(runID)
	return nil
}

// revokeRunTokens revokes every unrevoked token of the run inside tx: the Redis revoked-jti keys
// first (a failure rolls the transaction back, so the DB never says "revoked" while Redis still
// honors the token), then revoked_at/revoked_reason. Returns the revoked jtis.
func (r *Runs) revokeRunTokens(ctx context.Context, tx pgx.Tx, runID, reason string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT jti, expires_at FROM capability_tokens WHERE revoked_at IS NULL AND run_id = $1`, runID)
	if err != nil {
		return nil, fmt.Errorf("capability: list tokens: %w", err)
	}
	jtis, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Revoked])
	if err != nil {
		return nil, fmt.Errorf("capability: list tokens: %w", err)
	}
	if err := r.Revoke(ctx, jtis); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE capability_tokens SET revoked_at = now(), revoked_reason = $2
		WHERE run_id = $1 AND revoked_at IS NULL`, runID, reason); err != nil {
		return nil, fmt.Errorf("capability: mark revoked: %w", err)
	}
	return jtiList(jtis), nil
}

// Reissue gives a run paused at an approval a new capability after the api lost the old one (an
// api restart). It takes the same locks as Start (run row FOR UPDATE, agent row FOR SHARE) and
// refuses (RUN_KILLED) when the agent's kill switch fired after the run started, and unless the run exists and matches agent and user, has started, has not ended, is
// running or waiting_approval, the agent is not suspended and the run's pinned bundle is still
// the agent's. It also needs a live approval of the run (pending, or approved and not yet used):
// a run that is mid-step (no such approval) is RUN_NOT_RUNNING, and one whose approvals all
// expired is APPROVAL_EXPIRED. The new token expires with the approval window, never later:
// min(TTL, approval deadline + UseWindow) for a pending approval (it may still be decided at the
// last moment), the use deadline for an approved one. Every earlier token of the run is revoked (as End does), the
// new one is minted with the same claims derivation as Start, and a `capability_reissued` record
// (run, number of revoked tokens, new jti; never the token) is appended to the run's audit chain.
func (r *Runs) Reissue(ctx context.Context, runID, agentID, userID string) (string, error) {
	if runID == "" || agentID == "" || userID == "" {
		return "", fmt.Errorf("%w: run, agent and user are required", ErrInvalidArgument)
	}
	var token string
	err := r.DB.Tx(ctx, func(tx pgx.Tx) error {
		var dbAgent, dbUser, status string
		var queryValue *string
		var sha []byte
		var endedAt *time.Time
		err := tx.QueryRow(ctx, `
			SELECT agent_id, user_id, status::text, query_value_id, policy_bundle_sha, ended_at
			FROM runs WHERE id = $1 FOR UPDATE`, runID).
			Scan(&dbAgent, &dbUser, &status, &queryValue, &sha, &endedAt)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrRunNotFound
		case err != nil:
			return fmt.Errorf("capability: load run: %w", err)
		case dbAgent != agentID || dbUser != userID:
			return ErrRunMismatch
		}
		var suspended bool
		var bundleID string
		if err := tx.QueryRow(ctx, `SELECT suspended_at IS NOT NULL, policy_bundle_id FROM agents WHERE id = $1 FOR SHARE`,
			agentID).Scan(&suspended, &bundleID); err != nil {
			return fmt.Errorf("capability: load agent: %w", err)
		}
		// A kill switch that fired after the run started ends its authority for good, even once the
		// agent is restored (restore lifts the suspension, not the kill of the runs it stopped).
		// The event is stamped with clock_timestamp() when written (not the transaction's start), so a
		// revoke that began just before the run was created still counts as after it.
		var killed bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM security_events
			  WHERE kind = 'kill_switch' AND details->>'agent_id' = $1
			    AND created_at >= (SELECT started_at FROM runs WHERE id = $2))`,
			agentID, runID).Scan(&killed); err != nil {
			return fmt.Errorf("capability: kill switch check: %w", err)
		}
		switch {
		case endedAt != nil:
			return ErrRunEnded
		case suspended:
			return ErrAgentSuspended
		case killed:
			return ErrRunKilled
		case queryValue == nil || (status != "running" && status != "waiting_approval"):
			return ErrRunNotRunning
		}
		claims, err := r.claimsFromBundle(ctx, tx, bundleID, sha)
		if err != nil {
			return err
		}
		var userOn bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM (SELECT 1 FROM principals WHERE id = $1 AND kind = 'user' AND disabled_at IS NULL FOR SHARE) u)`, userID).Scan(&userOn); err != nil {
			return fmt.Errorf("capability: user check: %w", err)
		}
		if !userOn {
			return ErrRunNotRunning // a disabled user's run gets no new authority
		}
		reason := "approval"
		bound, err := r.approvalBound(ctx, tx, runID, status)
		if errors.Is(err, ErrRunNotRunning) && status == "running" {
			// Mid-work, not paused: allowed while the run has a live step (ready or working).
			var live bool
			if qerr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM run_steps WHERE run_id = $1 AND status IN ('ready','working'))`, runID).Scan(&live); qerr != nil {
				return fmt.Errorf("capability: live step check: %w", qerr)
			}
			if live {
				bound, reason, err = time.Time{}, "recovered", nil // the normal TTL
			}
		}
		if err != nil {
			return err
		}
		claims.RunID, claims.AgentID, claims.UserID = runID, agentID, userID
		old, err := r.revokeRunTokens(ctx, tx, runID, "reissued")
		if err != nil {
			return err
		}
		tok, claims, err := r.MintUntil(claims, bound)
		if err != nil {
			return err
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
		payload := map[string]any{"run_id": runID, "revoked_jtis": len(old), "new_jti": claims.ID, "reason": reason}
		full, err := canon.JCS(payload)
		if err != nil {
			return fmt.Errorf("capability: audit payload: %w", err)
		}
		red, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("capability: audit payload: %w", err)
		}
		if _, err := audit.Append(ctx, tx, audit.Decision{
			RunID: runID, Stage: "capability", Effect: "allow", Reasons: []string{"capability_reissued"},
			BundleSHA: sha, InputSHA256: canon.SHA256(full), InputRedacted: red,
		}); err != nil {
			return err
		}
		token = tok
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// approvalBound is the latest moment a reissued token may still be needed: the run must have a live
// approval (pending before its deadline, or approved, unused and before its use deadline). A
// run without one is not paused: RUN_NOT_RUNNING while running (mid-step), APPROVAL_EXPIRED
// while waiting_approval (every approval has expired).
func (r *Runs) approvalBound(ctx context.Context, tx pgx.Tx, runID, status string) (time.Time, error) {
	rows, err := tx.Query(ctx, `
		SELECT a.status::text, a.expires_at FROM approvals a JOIN tool_calls tc ON tc.id = a.tool_call_id
		WHERE tc.run_id = $1 AND a.expires_at > now()
		  AND (a.status = 'pending' OR (a.status = 'approved' AND a.consumed_at IS NULL))`, runID)
	if err != nil {
		return time.Time{}, fmt.Errorf("capability: list approvals: %w", err)
	}
	type row struct {
		Status  string
		Expires time.Time
	}
	live, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return time.Time{}, fmt.Errorf("capability: list approvals: %w", err)
	}
	var bound time.Time
	for _, a := range live {
		end := a.Expires
		if a.Status == "pending" {
			end = end.Add(approvals.UseWindow) // decided at the last moment, then usable for UseWindow
		}
		if end.After(bound) {
			bound = end
		}
	}
	switch {
	case len(live) > 0:
		return bound, nil
	case status == "waiting_approval":
		return time.Time{}, ErrApprovalExpired
	default:
		return time.Time{}, ErrRunNotRunning
	}
}

// RevokeResult summarizes a kill switch activation.
type RevokeResult struct {
	RevokedJTIs int      `json:"revoked_jtis"`
	Runs        []string `json:"runs"`
}

// RevokeAgent is the kill switch. In one transaction it suspends the agent first (taking the
// agent row lock, which serializes against Start), then lists every unexpired unrevoked token,
// adds the agent and those jtis to the Redis revocation sets, marks the tokens revoked and writes
// a kill_switch security event. The agent-level Redis key makes S1 deny every token of the agent
// regardless of enumeration. If Redis fails the suspension and the event are still committed
// (tokens stay unmarked in the DB so a retry finds them) and the error is returned for a retry.
// Afterwards the MCP sessions of all the agent's live runs are closed.
func (r *Runs) RevokeAgent(ctx context.Context, agentID, principal, reason string) (RevokeResult, error) {
	var res RevokeResult
	var redisErr error
	err := r.DB.Tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE agents SET suspended_at = COALESCE(suspended_at, now()) WHERE id = $1`, agentID)
		if err != nil {
			return fmt.Errorf("capability: suspend agent: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return ErrAgentNotFound
		}
		rows, err := tx.Query(ctx, `
			SELECT jti, expires_at FROM capability_tokens
			WHERE agent_id = $1 AND revoked_at IS NULL AND expires_at > now()`, agentID)
		if err != nil {
			return fmt.Errorf("capability: list tokens: %w", err)
		}
		jtis, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Revoked])
		if err != nil {
			return fmt.Errorf("capability: list tokens: %w", err)
		}
		// Runs whose sessions must close: every live run of the agent, token or not.
		rrows, err := tx.Query(ctx, `
			SELECT id FROM runs WHERE agent_id = $1 AND status IN ('running', 'waiting_approval')
			UNION SELECT run_id FROM capability_tokens WHERE jti = ANY($2)`, agentID, jtiList(jtis))
		if err != nil {
			return fmt.Errorf("capability: list runs: %w", err)
		}
		runs, err := pgx.CollectRows(rrows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("capability: list runs: %w", err)
		}
		slices.Sort(runs)
		if runs == nil {
			runs = []string{}
		}
		redisErr = errors.Join(r.RevokeAgentKey(ctx, agentID), r.Revoke(ctx, jtis))
		if redisErr == nil {
			if _, err := tx.Exec(ctx, `
				UPDATE capability_tokens SET revoked_at = now(), revoked_reason = 'kill_switch'
				WHERE jti = ANY($1) AND revoked_at IS NULL`, jtiList(jtis)); err != nil {
				return fmt.Errorf("capability: mark revoked: %w", err)
			}
		}
		details, err := json.Marshal(map[string]any{
			"agent_id": agentID, "revoked_jtis": len(jtis), "runs": runs, "by": principal, "reason": reason, "redis_ok": redisErr == nil,
		})
		if err != nil {
			return fmt.Errorf("capability: event details: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO security_events (kind, severity, details, created_at)
			VALUES ('kill_switch', 'critical', $1, clock_timestamp())`, details); err != nil {
			return fmt.Errorf("capability: security event: %w", err)
		}
		res = RevokeResult{RevokedJTIs: len(jtis), Runs: runs}
		return nil
	})
	if err != nil {
		return RevokeResult{}, err
	}
	for _, run := range res.Runs {
		r.Sessions.CloseRun(run)
	}
	if redisErr != nil {
		return RevokeResult{}, redisErr
	}
	return res, nil
}

// RestoreAgent undoes the kill switch for the agent: in one transaction it clears suspended_at and
// writes an agent_restored security event (who, which agent, why); after the commit it removes the
// agent from the Redis revoked set. Capability tokens revoked by the kill switch stay revoked (their
// jti keys and rows are untouched).
//
// Redis is not transactional, so the order decides what a failure leaves behind, and S1 reads only
// Redis. Every failure here must leave the agent BLOCKED, never suspended in the DB but allowed:
//   - The SREM comes after the commit. A crash, a cancelled request or a failed commit before it
//     leaves the entry set (blocked), and the restore can simply be repeated. (Clearing it before the
//     commit would leave the agent unblocked in Redis while a rollback leaves it suspended.)
//   - A RevokeAgent that lands between the commit and the SREM is caught by the re-read: it takes the
//     agent row lock and writes its SADD before its own commit, so reading suspended_at FOR SHARE
//     waits for it, sees the suspension and puts the entry back.
//   - If the re-read fails the entry is put back anyway (unknown state: block).
//   - The Redis work runs on context.WithoutCancel with a deadline: a client that disconnects after
//     the commit must not leave the two stores disagreeing.
//
// On startup ResyncRevoked re-adds the entry of every suspended agent, which covers a Redis that lost
// its data.
func (r *Runs) RestoreAgent(ctx context.Context, agentID, principal, reason string) error {
	err := r.DB.Tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE agents SET suspended_at = NULL WHERE id = $1`, agentID)
		if err != nil {
			return fmt.Errorf("capability: restore agent: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return ErrAgentNotFound
		}
		details, err := json.Marshal(map[string]any{"agent_id": agentID, "by": principal, "reason": reason})
		if err != nil {
			return fmt.Errorf("capability: event details: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO security_events (kind, severity, details) VALUES ('agent_restored', 'high', $1)`, details); err != nil {
			return fmt.Errorf("capability: security event: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := r.RestoreAgentKey(bg, agentID); err != nil {
		return err // still in the set: blocked; repeat the restore
	}
	var suspended bool
	if err := r.DB.Pool.QueryRow(bg, `SELECT suspended_at IS NOT NULL FROM agents WHERE id = $1 FOR SHARE`, agentID).Scan(&suspended); err != nil {
		return errors.Join(fmt.Errorf("capability: re-read suspension: %w", err), r.RevokeAgentKey(bg, agentID))
	}
	if suspended { // a revoke won the race: it must stay blocked
		return r.RevokeAgentKey(bg, agentID)
	}
	return nil
}

// ResyncRevoked puts every suspended agent into the Redis revoked set (S1 reads only Redis). The
// firewall runs it at startup: after a crash between a commit and its Redis write, or a Redis that
// lost its data, the database is the truth and the set must never be smaller than it. It only adds.
func (r *Runs) ResyncRevoked(ctx context.Context) (int, error) {
	rows, err := r.DB.Pool.Query(ctx, `SELECT id FROM agents WHERE suspended_at IS NOT NULL`)
	if err != nil {
		return 0, fmt.Errorf("capability: list suspended agents: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("capability: list suspended agents: %w", err)
	}
	for _, id := range ids {
		if err := r.RevokeAgentKey(ctx, id); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// WatchRevoked runs ResyncRevoked every interval until ctx ends, so a Redis flush or a revoke whose
// Redis write failed is repaired while the firewall runs, not only at startup. A failure is logged
// and retried on the next tick (the next sync is the repair; S1 keeps failing closed meanwhile).
func (r *Runs) WatchRevoked(ctx context.Context, interval time.Duration, log *slog.Logger) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := r.ResyncRevoked(ctx); err != nil && ctx.Err() == nil {
				log.Error("periodic revoked-agent re-sync failed", "err", err)
			}
		}
	}
}

func jtiList(tokens []Revoked) []string {
	out := make([]string, len(tokens))
	for i, t := range tokens {
		out[i] = t.JTI
	}
	return out
}
