package pipeline

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/codes"
)

// ErrStepRunNotFound is returned by StepOutcome for an unknown run.
var ErrStepRunNotFound = errors.New("pipeline: run not found")

// StepResult is what the api learns about a call it lost the answer to. No content.
type StepResult struct {
	Outcome       string `json:"outcome"` // none | done | failed | pending_approval | unknown
	Changes       bool   `json:"changes"`
	OutputValueID string `json:"output_value_id,omitempty"`
	Code          string `json:"code,omitempty"`
	ApprovalID    string `json:"approval_id,omitempty"`
	Kind          string `json:"kind,omitempty"`
}

type stepCall struct {
	ID, Status, Out, Code, Def, Approval string
	Started, Changes                     bool
}

// StepOutcome says what became of the call the run made for step.
//   - done: succeeded, with the output value id.
//   - pending_approval: an approval waits, or was approved and is not yet used (with its id).
//   - unknown: the call is executing, or it failed after it started (the tool may have run).
//   - failed: it surely never reached the tool (denied, or failed before it started).
//   - none: no row, or a row that never left `decided`, closed here so it can never start later.
//
// The call rows are locked (FOR UPDATE OF tc, the lock markExecuting takes first) so a call that
// starts at this moment is read as executing, never closed. Changes comes from the pinned tool
// record: false only for a low or medium risk tool with data-only sinks; any doubt is true.
func (p *Pipeline) StepOutcome(ctx context.Context, runID string, step int) (StepResult, error) {
	res := StepResult{Outcome: "none", Changes: true}
	err := p.DB.Tx(ctx, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM runs WHERE id = $1`, runID).Scan(&one); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrStepRunNotFound
			}
			return fmt.Errorf("find run: %w", err)
		}
		rows, err := tx.Query(ctx, `
			SELECT tc.id, tc.status, coalesce(tc.output_value_id, ''), coalesce(tc.error_code, ''), tc.tool_definition_id,
			  coalesce((SELECT a.id FROM approvals a WHERE a.tool_call_id = tc.id AND (a.status = 'pending'
			    OR (a.status = 'approved' AND a.consumed_at IS NULL AND a.expires_at > now())) LIMIT 1), ''),
			  tc.started_at IS NOT NULL, `+changesSQL+`
			FROM tool_calls tc WHERE tc.run_id = $1 AND tc.step_index = $2
			ORDER BY tc.created_at DESC, tc.id DESC FOR UPDATE OF tc`, runID, step)
		if err != nil {
			return fmt.Errorf("list calls: %w", err)
		}
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[stepCall])
		if err != nil {
			return fmt.Errorf("list calls: %w", err)
		}
		var pick *stepCall
		rank := func(c stepCall) int { // what the caller must know first
			switch {
			case c.Status == "succeeded":
				return 6
			case c.Status == "executing" || (c.Status == "failed" && c.Started):
				return 5
			case c.Status == "pending_approval" && c.Approval != "":
				return 4
			case c.Status == "decided":
				return 3
			case c.Status == "failed" && !c.Started && c.Code == CodeNotExecutable:
				return 2 // closed by an earlier question; above the denials of repeated sends
			}
			return 1
		}
		for i := range list {
			if pick == nil || rank(list[i]) > rank(*pick) {
				pick = &list[i]
			}
		}
		if pick == nil {
			return nil
		}
		// Every other call of this step that never left `decided` is closed too: it can never start
		// later, and it must not block the step for a repeat.
		for _, c := range list {
			if c.Status != "decided" || c.ID == pick.ID {
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE tool_calls SET status = 'failed', error_code = $2, finished_at = now() WHERE id = $1 AND status = 'decided'`,
				c.ID, CodeNotExecutable); err != nil {
				return fmt.Errorf("close decided call: %w", err)
			}
		}
		res.Changes = pick.Changes
		switch {
		case pick.Status == "succeeded":
			res.Outcome, res.OutputValueID = "done", pick.Out
		case pick.Status == "executing" || (pick.Status == "failed" && pick.Started):
			res.Outcome = "unknown"
			if pick.Code != "" && codes.Ran(pick.Code) != "no" {
				res.Code = pick.Code // a reason that says "did not run" would contradict unknown
			}
		case pick.Status == "pending_approval" && pick.Approval != "":
			res.Outcome, res.ApprovalID = "pending_approval", pick.Approval
			if err := tx.QueryRow(ctx, `SELECT kind FROM approvals WHERE id = $1`, pick.Approval).Scan(&res.Kind); err != nil {
				return fmt.Errorf("approval kind: %w", err)
			}
		case pick.Status == "decided":
			tag, err := tx.Exec(ctx, `UPDATE tool_calls SET status = 'failed', error_code = $2, finished_at = now() WHERE id = $1 AND status = 'decided'`,
				pick.ID, CodeNotExecutable)
			if err != nil {
				return fmt.Errorf("close decided call: %w", err)
			}
			if tag.RowsAffected() != 1 {
				return errors.New("close decided call: row changed under the lock")
			}
			res.Outcome, res.Changes = "none", true
		case pick.Status == "failed" && !pick.Started && pick.Code == CodeNotExecutable:
			res.Outcome, res.Changes = "none", true // closed by an earlier question: it never started
		case pick.Status == "pending_approval": // approved, but not used in time: it never started
			var own bool
			if err := tx.QueryRow(ctx, `SELECT coalesce(bool_and(kind = 'user_confirm'), false) FROM approvals WHERE tool_call_id = $1`,
				pick.ID).Scan(&own); err != nil {
				return fmt.Errorf("approval kind: %w", err)
			}
			res.Outcome, res.Code = "failed", CodeApprovalTimeout
			if own {
				res.Code = CodeConfirmTimeout
			}
		default: // failed before it started, or blocked
			res.Outcome, res.Code = "failed", pick.Code
			if res.Code == "" {
				res.Code = pick.Status
			}
		}
		return nil
	})
	return res, err
}
