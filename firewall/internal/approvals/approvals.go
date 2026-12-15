// Package approvals holds the approval records of REQUIRE_APPROVAL calls: creation inside the
// decision transaction, the exact-call binding check of a resubmission, single-use consumption,
// and the decision (four-eyes, timeout) and sweep paths. The firewall enforces all of it; no UI
// or client is trusted.
package approvals

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/canon"
)

const (
	// Timeout is how long a pending approval waits for a decision (spec FR-08).
	Timeout = 10 * time.Minute
	// UseWindow is how long an approved approval can be resubmitted, counted from the decision.
	UseWindow = 10 * time.Minute
	// RequestedFrom is the group a pending approval is addressed to.
	RequestedFrom = "group:approvers"
)

// Refusals of a resubmission with an approval_id (response codes).
var (
	ErrRejected = errors.New("approval was rejected")
	ErrTimeout  = errors.New("approval expired")
	ErrMismatch = errors.New("approval does not match this call")
)

// ArgsDigest is sha256(JCS(arg refs)): the exact-call binding of an approval (design 6.1).
func ArgsDigest(argsRefsJSON []byte) ([]byte, error) {
	var v any
	if err := unmarshalNumbers(argsRefsJSON, &v); err != nil {
		return nil, err
	}
	b, err := canon.JCS(v)
	if err != nil {
		return nil, err
	}
	return canon.SHA256(b), nil
}

// New is a pending approval to insert in the decision transaction.
type New struct {
	ToolCallID, RunID string
	DecisionID        int64
	Reasons           []string
	Provenance        []byte // shown_provenance JSON
	ArgsDigest        []byte
	Now               time.Time
}

// Insert creates the pending record, links it from the tool call and parks the run in
// waiting_approval. It runs inside the caller's transaction.
func Insert(ctx context.Context, tx pgx.Tx, n New) (string, error) {
	if n.Now.IsZero() {
		n.Now = time.Now()
	}
	id := "ap_" + uuid.NewString()
	if _, err := tx.Exec(ctx, `
		INSERT INTO approvals (id, tool_call_id, decision_id, requested_from, status, shown_provenance, expires_at, args_digest, reasons)
		VALUES ($1,$2,$3,$4,'pending',$5,$6,$7,$8)`,
		id, n.ToolCallID, n.DecisionID, RequestedFrom, n.Provenance, n.Now.Add(Timeout), n.ArgsDigest, n.Reasons); err != nil {
		return "", fmt.Errorf("insert approval: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE tool_calls SET approval_id = $2 WHERE id = $1`, n.ToolCallID, id); err != nil {
		return "", fmt.Errorf("link approval: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE runs SET status = 'waiting_approval' WHERE id = $1 AND status = 'running'`, n.RunID); err != nil {
		return "", fmt.Errorf("park run: %w", err)
	}
	return id, nil
}

// Grant is a validated approval for one resubmitted call.
type Grant struct{ ID string }

// Check validates a resubmission against the approval: same run, same tool, same argument digest,
// same pinned bundle, approved, unused, in time. It is a read; Consume makes it single use.
// Errors other than the three refusals are infrastructure failures (the call fails closed).
func Check(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id, runID, tool string, argsDigest, bundleSHA []byte, now time.Time) (*Grant, error) {
	var (
		status         string
		expires        time.Time
		consumed       *time.Time
		digest, bundle []byte
		apRun, apTool  string
	)
	err := q.QueryRow(ctx, `
		SELECT a.status::text, a.expires_at, a.consumed_at, a.args_digest, tc.run_id, td.tool_name, pd.policy_bundle_sha
		FROM approvals a
		JOIN tool_calls tc ON tc.id = a.tool_call_id
		JOIN tool_definitions td ON td.id = tc.tool_definition_id
		JOIN policy_decisions pd ON pd.id = a.decision_id
		WHERE a.id = $1`, id).Scan(&status, &expires, &consumed, &digest, &apRun, &apTool, &bundle)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, fmt.Errorf("%w: unknown approval", ErrMismatch)
	case err != nil:
		return nil, fmt.Errorf("load approval: %w", err)
	}
	if apRun != runID || apTool != tool || !bytesEq(digest, argsDigest) || !bytesEq(bundle, bundleSHA) {
		return nil, fmt.Errorf("%w: run, tool, arguments or bundle differ", ErrMismatch)
	}
	switch status {
	case "rejected":
		return nil, ErrRejected
	case "expired":
		return nil, ErrTimeout
	case "pending":
		if now.After(expires) {
			return nil, ErrTimeout
		}
		return nil, fmt.Errorf("%w: not decided yet", ErrMismatch)
	case "approved":
	default:
		return nil, fmt.Errorf("approval status %q", status)
	}
	if consumed != nil {
		return nil, fmt.Errorf("%w: already used", ErrMismatch)
	}
	if now.After(expires) {
		return nil, ErrTimeout
	}
	return &Grant{ID: id}, nil
}

// Consume marks the approval used inside the decision transaction. A concurrent resubmission
// that got there first leaves zero rows: ErrMismatch.
func Consume(ctx context.Context, tx pgx.Tx, id string) error {
	tag, err := tx.Exec(ctx, `UPDATE approvals SET consumed_at = now() WHERE id = $1 AND status = 'approved' AND consumed_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("consume approval: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: already used", ErrMismatch)
	}
	return nil
}

func bytesEq(a, b []byte) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}
