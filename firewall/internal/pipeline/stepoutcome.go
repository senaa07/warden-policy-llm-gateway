package pipeline

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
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
}

// StepOutcome says what became of the call the run made for step. A row that never left
// `decided` is closed here, in the same transaction that reads it (under the run row lock the
// decision path takes), so it can never start later: the answer is then "none". Changes comes
// from the pinned tool record: false only for a tool of risk low or medium whose sinks are all
// data; any doubt (no row, unknown risk, other sink) is true.
func (p *Pipeline) StepOutcome(ctx context.Context, runID string, step int) (StepResult, error) {
	res := StepResult{Outcome: "none", Changes: true}
	err := p.DB.Tx(ctx, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM runs WHERE id = $1 FOR UPDATE`, runID).Scan(&one); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrStepRunNotFound
			}
			return fmt.Errorf("lock run: %w", err)
		}
		rows, err := tx.Query(ctx, `
			SELECT tc.id, tc.Status, coalesce(tc.output_value_id, ''), coalesce(tc.error_code, ''), tc.tool_definition_id,
			  coalesce((SELECT a.id FROM approvals a WHERE a.tool_call_id = tc.id AND a.status = 'pending' LIMIT 1), '')
			FROM tool_calls tc WHERE tc.run_id = $1 AND tc.step_index = $2 ORDER BY tc.created_at DESC, tc.id DESC`, runID, step)
		if err != nil {
			return fmt.Errorf("list calls: %w", err)
		}
		type call struct{ ID, Status, Out, Code, Def, Approval string }
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[call])
		if err != nil {
			return fmt.Errorf("list calls: %w", err)
		}
		var pick *call
		rank := func(c call) int { // what the caller must know first: it ran, it may have run, it waits
			switch {
			case c.Status == "succeeded":
				return 5
			case c.Status == "executing" || c.Code == CodeExecInterrupted:
				return 4
			case c.Status == "pending_approval" && c.Approval != "":
				return 3
			case c.Status == "decided":
				return 2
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
		res.Changes, err = changesOf(ctx, tx, pick.Def)
		if err != nil {
			return err
		}
		switch {
		case pick.Status == "succeeded":
			res.Outcome, res.OutputValueID = "done", pick.Out
		case pick.Status == "executing" || pick.Code == CodeExecInterrupted:
			res.Outcome = "unknown"
		case pick.Status == "pending_approval" && pick.Approval != "":
			res.Outcome, res.ApprovalID = "pending_approval", pick.Approval
		case pick.Status == "decided":
			if _, err := tx.Exec(ctx, `UPDATE tool_calls SET status = 'failed', error_code = $2, finished_at = now() WHERE id = $1 AND status = 'decided'`,
				pick.ID, CodeNotExecutable); err != nil {
				return fmt.Errorf("close decided call: %w", err)
			}
			res.Outcome, res.Changes = "none", true
		default: // failed, blocked, or a pending_approval whose approval is no longer pending
			res.Outcome, res.Code = "failed", pick.Code
			if res.Code == "" {
				res.Code = pick.Status
			}
		}
		return nil
	})
	return res, err
}

// changesOf reads the pinned tool record: true unless the tool is low or medium risk and every
// sink is a plain data sink.
func changesOf(ctx context.Context, tx pgx.Tx, def string) (bool, error) {
	var risk string
	if err := tx.QueryRow(ctx, `SELECT risk::text FROM tool_definitions WHERE id = $1`, def).Scan(&risk); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return true, nil
		}
		return true, fmt.Errorf("tool record: %w", err)
	}
	if risk != "low" && risk != "medium" {
		return true, nil
	}
	var other bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tool_sinks WHERE tool_definition_id = $1 AND sink_kind <> 'data')`, def).Scan(&other); err != nil {
		return true, fmt.Errorf("tool sinks: %w", err)
	}
	return other, nil
}
