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
	// UseWindow is how long an approved approval can be resubmitted, counted from the decision
	// (approve sets expires_at = decided_at + UseWindow, so request-to-use can reach ~20 min; the
	// 10 min decision timeout of FR-08 is unchanged). An approved approval that is never used just
	// ages out: it is not moved to expired and writes no audit row, and the original
	// pending_approval tool_calls row stays as the record of the request.
	UseWindow = 10 * time.Minute
	// RequestedFrom is who a pending approval is addressed to: the approver role (there is no
	// approvers group; eligibility is the role, checked when someone decides).
	RequestedFrom = "role:approver"
	// The kinds of approvals.kind. KindApprover is decided by someone with the approver role;
	// KindUserConfirm only by the run's own user, about the exact call.
	KindApprover    = "approver"
	KindUserConfirm = "user_confirm"
	// requestedFromUser addresses a confirmation. The column's check allows only "role:..."; nobody
	// holds this as a role, and who may decide follows from kind, never from this text.
	requestedFromUser = "role:run_user"
)

// Refusals of a resubmission with an approval_id (response codes).
var (
	ErrRejected = errors.New("approval was rejected")
	ErrTimeout  = errors.New("approval expired")
	ErrMismatch = errors.New("approval does not match this call")
	// ErrPending: the approval matches but is not decided yet. Check also returns the Grant, whose
	// ToolCallID names the pending call, so the caller can answer pending_approval for it.
	ErrPending = errors.New("approval is not decided yet")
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
	Kind              string // "" is KindApprover
}

// Insert creates the pending record, links it from the tool call and parks the run in
// waiting_approval. It runs inside the caller's transaction.
func Insert(ctx context.Context, tx pgx.Tx, n New) (string, error) {
	if n.Now.IsZero() {
		n.Now = time.Now()
	}
	id := "ap_" + uuid.NewString()
	from := RequestedFrom
	switch n.Kind {
	case "":
		n.Kind = KindApprover
	case KindUserConfirm:
		from = requestedFromUser
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO approvals (id, tool_call_id, decision_id, requested_from, status, shown_provenance, expires_at, args_digest, reasons, kind)
		VALUES ($1,$2,$3,$4,'pending',$5,$6,$7,$8,$9)`,
		id, n.ToolCallID, n.DecisionID, from, n.Provenance, n.Now.Add(Timeout), n.ArgsDigest, n.Reasons, n.Kind); err != nil {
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

// Grant is a validated approval for one resubmitted call. ToolCallID is the original pending call;
// Reasons are the approval reasons of the original decision.
type Grant struct {
	ID, ToolCallID string
	Reasons        []string
	Kind           string
	// Confirmed: an approver approval that was created from a used confirmation of this same run,
	// tool, arguments and bundle.
	Confirmed bool
}

// Check validates a resubmission against the approval: same run, same tool, same argument digest,
// same pinned bundle, approved, unused, in time. It is a read; Consume makes it single use.
// Errors other than the three refusals are infrastructure failures (the call fails closed). Once the
// call matches, a refusal carries the Grant too, so the caller knows which kind refused it.
func Check(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id, runID, tool string, argsDigest, bundleSHA []byte, now time.Time) (*Grant, error) {
	var (
		status         string
		expires        time.Time
		consumed       *time.Time
		digest, bundle []byte
		apRun, apTool  string
		tcID           string
		reasons        []string
		kind           string
		confirmed      bool
	)
	err := q.QueryRow(ctx, `
		SELECT a.status::text, a.expires_at, a.consumed_at, a.args_digest, tc.run_id, td.tool_name, pd.policy_bundle_sha, a.tool_call_id, a.reasons, a.kind,
		       EXISTS (SELECT 1 FROM approvals u
		               JOIN tool_calls utc ON utc.id = u.tool_call_id
		               JOIN tool_definitions utd ON utd.id = utc.tool_definition_id
		               JOIN policy_decisions upd ON upd.id = u.decision_id
		               WHERE u.id = a.shown_provenance->>'confirmation_id' AND u.kind = 'user_confirm'
		                 AND u.status = 'approved' AND u.consumed_at IS NOT NULL AND u.args_digest = a.args_digest
		                 AND utc.run_id = tc.run_id AND utd.tool_name = td.tool_name AND upd.policy_bundle_sha = pd.policy_bundle_sha)
		FROM approvals a
		JOIN tool_calls tc ON tc.id = a.tool_call_id
		JOIN tool_definitions td ON td.id = tc.tool_definition_id
		JOIN policy_decisions pd ON pd.id = a.decision_id
		WHERE a.id = $1`, id).Scan(&status, &expires, &consumed, &digest, &apRun, &apTool, &bundle, &tcID, &reasons, &kind, &confirmed)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, fmt.Errorf("%w: unknown approval", ErrMismatch)
	case err != nil:
		return nil, fmt.Errorf("load approval: %w", err)
	}
	if apRun != runID || apTool != tool || !bytesEq(digest, argsDigest) || !bytesEq(bundle, bundleSHA) {
		return nil, fmt.Errorf("%w: run, tool, arguments or bundle differ", ErrMismatch)
	}
	g := &Grant{ID: id, ToolCallID: tcID, Reasons: reasons, Kind: kind, Confirmed: confirmed}
	switch status {
	case "rejected":
		return g, ErrRejected
	case "expired":
		return g, ErrTimeout
	case "pending":
		if now.After(expires) {
			return g, ErrTimeout
		}
		return g, ErrPending
	case "approved":
	default:
		return nil, fmt.Errorf("approval status %q", status)
	}
	if consumed != nil {
		return nil, fmt.Errorf("%w: already used", ErrMismatch)
	}
	if now.After(expires) {
		return g, ErrTimeout
	}
	return g, nil
}

// Consume marks the approval used inside the decision transaction. It re-checks the deadline
// against the database clock, so use is atomic with the check. A concurrent resubmission that got
// there first (or an approval that expired meanwhile) leaves zero rows: ErrMismatch.
func Consume(ctx context.Context, tx pgx.Tx, id string) error {
	tag, err := tx.Exec(ctx, `UPDATE approvals SET consumed_at = now() WHERE id = $1 AND status = 'approved' AND consumed_at IS NULL AND expires_at > now()`, id)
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
