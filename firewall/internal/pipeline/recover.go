package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/audit"
)

// orphan is a tool call that will never complete on its own.
type orphan struct {
	ID, Run, Tool string
	Bundle        []byte
}

// failOrphans marks the calls selected by where as failed with code, appends an audit row (stage
// S9, effect allow: the decision stands, the outcome is recorded) and a security event for each,
// in one transaction. SKIP LOCKED leaves rows a concurrent result post or execution holds. The
// run is not halted: an interrupted call is not evidence of an attack.
func (x *ToolExecutor) failOrphans(ctx context.Context, where string, args []any, code, severity string) (int, error) {
	n := 0
	err := x.DB.Tx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT tc.id, tc.run_id, td.tool_name, r.policy_bundle_sha
			FROM tool_calls tc JOIN tool_definitions td ON td.id = tc.tool_definition_id JOIN runs r ON r.id = tc.run_id
			WHERE `+where+` ORDER BY tc.created_at FOR UPDATE OF tc SKIP LOCKED`, args...)
		if err != nil {
			return err
		}
		os, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (orphan, error) {
			var o orphan
			return o, r.Scan(&o.ID, &o.Run, &o.Tool, &o.Bundle)
		})
		if err != nil {
			return err
		}
		for _, o := range os {
			if _, err := tx.Exec(ctx, `UPDATE tool_calls SET started_at = CASE WHEN status = 'executing' THEN coalesce(started_at, created_at) ELSE started_at END,
				status='failed', error_code=$2, finished_at=now() WHERE id=$1`, o.ID, code); err != nil {
				return err
			}
			redacted, _ := json.Marshal(map[string]any{"tool": o.Tool, "outcome": code})
			sum := sha256.Sum256(redacted)
			if _, err := audit.Append(ctx, tx, audit.Decision{
				RunID: o.Run, ToolCallID: o.ID, Stage: "S9", Effect: "allow", Reasons: []string{code},
				BundleSHA: o.Bundle, InputSHA256: sum[:], InputRedacted: redacted,
			}); err != nil {
				return err
			}
			details, _ := json.Marshal(map[string]any{"run_id": o.Run, "tool": o.Tool, "tool_call_id": o.ID, "code": code})
			if _, err := tx.Exec(ctx, `INSERT INTO security_events (kind, severity, run_id, details) VALUES ($1,$2,$3,$4)`,
				"execution_"+map[string]string{CodeExecInterrupted: "interrupted", CodeExternalResultTimeout: "result_timeout"}[code], severity, o.Run, details); err != nil {
				return err
			}
			x.Metrics.ToolCall(o.Tool, "failed")
			n++
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("fail orphaned calls (%s): %w", code, err)
	}
	return n, nil
}

// RecoverInterrupted runs once at startup, before the firewall serves: a call left `executing`
// may or may not have run, and a `decided` sandbox call never started; both become failed with
// EXECUTION_INTERRUPTED. Nothing is retried and the runs continue.
//
// Single-instance assumption: this and ExpireExternal assume one firewall process; a second
// instance starting up would fail the first one's in-flight `executing` calls.
func (x *ToolExecutor) RecoverInterrupted(ctx context.Context) (int, error) {
	return x.failOrphans(ctx, `(tc.status = 'executing' OR (tc.status = 'decided' AND tc.executor = 'sandbox'))`, nil, CodeExecInterrupted, "medium")
}

// ExpireExternal fails `decided` external calls whose result did not arrive within twice the tool
// timeout (EXTERNAL_RESULT_TIMEOUT). A late post then gets 409.
func (x *ToolExecutor) ExpireExternal(ctx context.Context) (int, error) {
	limit, err := x.timeout(ctx)
	if err != nil {
		return 0, err
	}
	return x.failOrphans(ctx, `tc.status = 'decided' AND tc.executor = 'external' AND tc.created_at < now() - make_interval(secs => $1::float8)`,
		[]any{(2 * limit).Seconds()}, CodeExternalResultTimeout, "low")
}

// Sweep runs ExpireExternal every interval until ctx ends.
func (x *ToolExecutor) Sweep(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := x.ExpireExternal(ctx); err != nil {
				x.logger().Error("external result sweep", "err", err)
			} else if n > 0 {
				x.logger().Warn("external results expired", "calls", n)
			}
		}
	}
}
