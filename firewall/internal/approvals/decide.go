package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/canon"
	"github.com/senaa07/warden/firewall/internal/store"
)

// Errors of Decide (the API maps them to 403/404/409).
var (
	ErrNotFound       = errors.New("approval not found")
	ErrFourEyes       = errors.New("four-eyes: the run's user cannot decide this approval")
	ErrAlreadyDecided = errors.New("approval already decided")
	ErrExpired        = errors.New("approval timed out")
	ErrBadDecision    = errors.New("decision must be approve or reject")
)

// Audit codes of the S8 rows.
const (
	CodeRejected = "APPROVAL_REJECTED"
	CodeTimeout  = "APPROVAL_TIMEOUT"
	CodeGranted  = "APPROVAL_GRANTED"
	CodeMismatch = "APPROVAL_MISMATCH"
	// The same for a confirmation.
	CodeConfirmDeclined = "CONFIRM_DECLINED"
	CodeConfirmTimeout  = "CONFIRM_TIMEOUT"
)

// Service decides, lists and expires approvals.
type Service struct {
	DB *store.DB
	// FourEyes reports whether the bundle with this sha lists tool under approval.four_eyes. An
	// error fails the decision closed.
	FourEyes func(ctx context.Context, bundleSHA []byte, tool string) (bool, error)
	// Content reads a stored value's plaintext for read-time previews (nil: nothing is revealed).
	Content func(ctx context.Context, valueID string) ([]byte, error)
	// LiteralContent reads a sealed planner literal (above public) of a tool call's argument, as the
	// text the approver is shown (nil: nothing is revealed).
	LiteralContent func(ctx context.Context, toolCallID, param string) ([]byte, error)
	Log            *slog.Logger
	// CallArgs returns the exact arguments of a tool call. Confirmations need it (nil: they cannot
	// be read or approved).
	CallArgs func(ctx context.Context, toolCallID string) (map[string]CallArg, error)
	// Now is a test clock (default time.Now).
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) logger() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// View is an approval as the person deciding it sees it. It carries the literal text of the
// arguments, so it is only ever served to approvers, or (a confirmation) to the run's user.
type View struct {
	ID              string          `json:"id"`
	ToolCallID      string          `json:"tool_call_id"`
	RunID           string          `json:"run_id"`
	RunUser         string          `json:"run_user"`
	Tool            string          `json:"tool"`
	Status          string          `json:"status"`
	Reasons         []string        `json:"reasons"`
	RequestedFrom   string          `json:"requested_from"`
	ShownProvenance json.RawMessage `json:"shown_provenance"`
	ExpiresAt       time.Time       `json:"expires_at"`
	DecidedBy       *string         `json:"decided_by,omitempty"`
	DecidedAt       *time.Time      `json:"decided_at,omitempty"`
	Comment         *string         `json:"comment,omitempty"`
	Kind            string          `json:"kind"`
	// Args are the exact arguments, only in a confirmation served to the run's user.
	Args map[string]any `json:"args,omitempty"`
}

const viewSQL = `
	SELECT a.id, a.tool_call_id, tc.run_id, r.user_id, td.tool_name, a.status::text, a.reasons, a.requested_from,
	       a.shown_provenance, a.expires_at, a.decided_by, a.decided_at, a.comment, a.kind
	FROM approvals a
	JOIN tool_calls tc ON tc.id = a.tool_call_id
	JOIN runs r ON r.id = tc.run_id
	JOIN tool_definitions td ON td.id = tc.tool_definition_id`

func scanView(row pgx.Row) (View, error) {
	var v View
	err := row.Scan(&v.ID, &v.ToolCallID, &v.RunID, &v.RunUser, &v.Tool, &v.Status, &v.Reasons, &v.RequestedFrom,
		&v.ShownProvenance, &v.ExpiresAt, &v.DecidedBy, &v.DecidedAt, &v.Comment, &v.Kind)
	return v, err
}

// ValidStatus reports whether status is a filter List accepts ("" = all).
func ValidStatus(status string) bool {
	switch status {
	case "", "pending", "approved", "rejected", "expired":
		return true
	}
	return false
}

// List returns approvals with the given status ("" = all), newest first, as viewer may see them.
func (s *Service) List(ctx context.Context, status, viewer string) ([]View, error) {
	if !ValidStatus(status) {
		return nil, fmt.Errorf("unknown status %q", status)
	}
	rows, err := s.DB.Pool.Query(ctx, viewSQL+` WHERE a.kind = 'approver' AND ($1 = '' OR a.status::text = $1) ORDER BY a.expires_at DESC, a.id LIMIT 500`, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []View{}
	for rows.Next() {
		v, err := scanView(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		if err := s.reveal(ctx, &out[i], viewer); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Get returns one approver approval as viewer may see it. A confirmation is not found here.
func (s *Service) Get(ctx context.Context, id, viewer string) (View, error) {
	v, err := scanView(s.DB.Pool.QueryRow(ctx, viewSQL+` WHERE a.id = $1 AND a.kind = 'approver'`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return View{}, ErrNotFound
	}
	if err != nil {
		return View{}, err
	}
	return v, s.reveal(ctx, &v, viewer)
}

// Confirmation returns the confirmation id of a run of userID, with the exact arguments. Every other
// case (unknown id, an approver approval, another user's run) is ErrNotFound.
func (s *Service) Confirmation(ctx context.Context, id, userID string) (View, error) {
	v, err := s.confirmView(ctx, id, userID)
	if err != nil {
		return View{}, err
	}
	if v.Args, err = s.confirmArgs(ctx, v.ToolCallID, userID); err != nil {
		return View{}, fmt.Errorf("confirmation args: %w", err)
	}
	return v, nil
}

// confirmView is the confirmation without its arguments.
func (s *Service) confirmView(ctx context.Context, id, userID string) (View, error) {
	v, err := scanView(s.DB.Pool.QueryRow(ctx, viewSQL+` WHERE a.id = $1 AND a.kind = 'user_confirm' AND r.user_id = $2`, id, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return View{}, ErrNotFound
	}
	if err != nil {
		return View{}, err
	}
	return v, nil
}

// CallArg is one argument as the tool receives it. Referenced says it comes from a stored value,
// which only its Readers may see; the other arguments are the planner's own literals.
type CallArg struct {
	Value      any
	Referenced bool
	Readers    []string
}

// confirmArgs is the arguments as userID may see them. One the user cannot read is an error:
// nobody confirms what they cannot see.
func (s *Service) confirmArgs(ctx context.Context, toolCallID, userID string) (map[string]any, error) {
	if s.CallArgs == nil {
		return nil, errors.New("call arguments cannot be read")
	}
	args, err := s.CallArgs(ctx, toolCallID)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(args))
	for name, a := range args {
		if a.Referenced {
			ok, err := s.covers(ctx, userID, a.Readers)
			if err != nil {
				return nil, fmt.Errorf("readers of %s: %w", name, err)
			}
			if !ok {
				return nil, fmt.Errorf("argument %s: the run's user is not a reader", name)
			}
		}
		out[name] = a.Value
	}
	return out, nil
}

// IsOwnConfirmation reports whether id is a confirmation of a run of userID.
func (s *Service) IsOwnConfirmation(ctx context.Context, id, userID string) (bool, error) {
	var ok bool
	err := s.DB.Pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM approvals a JOIN tool_calls tc ON tc.id = a.tool_call_id
		JOIN runs r ON r.id = tc.run_id JOIN principals p ON p.id = r.user_id AND p.disabled_at IS NULL
		WHERE a.id = $1 AND a.kind = 'user_confirm' AND r.user_id = $2)`, id, userID).Scan(&ok)
	return ok, err
}

type locked struct {
	toolCallID, runID, runUser, tool, status, kind string
	expires                                        time.Time
	bundle                                         []byte
}

func lock(ctx context.Context, tx pgx.Tx, id string) (locked, error) {
	var l locked
	err := tx.QueryRow(ctx, `
		SELECT a.tool_call_id, tc.run_id, r.user_id, td.tool_name, a.status::text, a.expires_at, pd.policy_bundle_sha, a.kind
		FROM approvals a
		JOIN tool_calls tc ON tc.id = a.tool_call_id
		JOIN runs r ON r.id = tc.run_id
		JOIN tool_definitions td ON td.id = tc.tool_definition_id
		JOIN policy_decisions pd ON pd.id = a.decision_id
		WHERE a.id = $1 FOR UPDATE OF a`, id).Scan(&l.toolCallID, &l.runID, &l.runUser, &l.tool, &l.status, &l.expires, &l.bundle, &l.kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return l, ErrNotFound
	}
	return l, err
}

// auditRow appends the S8 row of a decision. The row holds ids and the decider, never a comment
// or any argument content.
func auditRow(ctx context.Context, tx pgx.Tx, l locked, id, effect, code, by string, at time.Time) error {
	payload := map[string]any{"approval_id": id, "tool": l.tool, "code": code}
	if by != "" {
		payload["decided_by"] = by
	}
	full, err := canon.JCS(payload)
	if err != nil {
		return err
	}
	red, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = audit.Append(ctx, tx, audit.Decision{
		RunID: l.runID, ToolCallID: l.toolCallID, Stage: "S8", Effect: effect, Reasons: []string{code + ":" + id},
		BundleSHA: l.bundle, InputSHA256: canon.SHA256(full), InputRedacted: red, DecidedAt: at,
	})
	return err
}

const unparkRun = `
	UPDATE runs SET status = 'running' WHERE id = $1 AND status = 'waiting_approval'
	AND NOT EXISTS (SELECT 1 FROM approvals a JOIN tool_calls tc ON tc.id = a.tool_call_id
	                WHERE tc.run_id = $1 AND a.status = 'pending')`

// refusedCode and timedOutCode are the codes of a refused and of an unanswered approval.
func (l locked) refusedCode() string {
	if l.kind == KindUserConfirm {
		return CodeConfirmDeclined
	}
	return CodeRejected
}

func (l locked) timedOutCode() string {
	if l.kind == KindUserConfirm {
		return CodeConfirmTimeout
	}
	return CodeTimeout
}

// expire marks a pending approval expired, blocks its call and appends a deny with its timeout code.
func expire(ctx context.Context, tx pgx.Tx, l locked, id string, at time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE approvals SET status = 'expired' WHERE id = $1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE tool_calls SET status = 'blocked', error_code = $2, finished_at = now() WHERE id = $1`, l.toolCallID, l.timedOutCode()); err != nil {
		return err
	}
	if err := auditRow(ctx, tx, l, id, "deny", l.timedOutCode(), "", at); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, unparkRun, l.runID)
	return err
}

// Decide records a decision. For an approver approval the caller has already checked the approver
// role; a confirmation is decided by the run's user only, and is not found for anyone else.
// Order of refusals: unknown, four-eyes, already decided, timed out (the timeout is recorded).
// The reply to a confirmation has no Args: they were read before the decision, and reading them
// again could only report a recorded decision as failed.
func (s *Service) Decide(ctx context.Context, id, principal, decision, comment string) (View, error) {
	if decision != "approve" && decision != "reject" {
		return View{}, ErrBadDecision
	}
	var timedOut bool
	var kind string
	err := s.DB.Tx(ctx, func(tx pgx.Tx) error {
		l, err := lock(ctx, tx, id)
		if err != nil {
			return err
		}
		kind = l.kind
		switch {
		case l.kind == KindUserConfirm:
			if principal != l.runUser {
				return ErrNotFound
			}
			if decision == "approve" {
				if _, err := s.confirmArgs(ctx, l.toolCallID, principal); err != nil {
					return fmt.Errorf("confirmation args: %w", err)
				}
			}
		case principal == l.runUser:
			fe, err := s.FourEyes(ctx, l.bundle, l.tool)
			if err != nil {
				return fmt.Errorf("four-eyes lookup: %w", err)
			}
			if fe {
				return ErrFourEyes
			}
		}
		if l.status != "pending" {
			return ErrAlreadyDecided
		}
		now := s.now()
		if now.After(l.expires) {
			timedOut = true
			return expire(ctx, tx, l, id, now)
		}
		if decision == "reject" {
			if _, err := tx.Exec(ctx, `UPDATE approvals SET status='rejected', decided_by=$2, decided_at=$3, comment=$4 WHERE id=$1`, id, principal, now, nullIfEmpty(comment)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE tool_calls SET status='blocked', error_code=$2, finished_at=now() WHERE id=$1`, l.toolCallID, l.refusedCode()); err != nil {
				return err
			}
			if err := auditRow(ctx, tx, l, id, "deny", l.refusedCode(), principal, now); err != nil {
				return err
			}
		} else {
			// The approval can be used for UseWindow from now (a late approval is not instantly stale).
			if _, err := tx.Exec(ctx, `UPDATE approvals SET status='approved', decided_by=$2, decided_at=$3, comment=$4, expires_at=$5 WHERE id=$1`,
				id, principal, now, nullIfEmpty(comment), now.Add(UseWindow)); err != nil {
				return err
			}
			if err := auditRow(ctx, tx, l, id, "allow", CodeGranted, principal, now); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, unparkRun, l.runID)
		return err
	})
	if err != nil {
		return View{}, err
	}
	if timedOut {
		return View{}, ErrExpired
	}
	if kind == KindUserConfirm {
		return s.confirmView(ctx, id, principal)
	}
	return s.Get(ctx, id, principal)
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// SweepOnce expires overdue pending approvals (one transaction each) and returns how many.
func (s *Service) SweepOnce(ctx context.Context) (int, error) {
	rows, err := s.DB.Pool.Query(ctx, `SELECT id FROM approvals WHERE status = 'pending' AND expires_at < $1 ORDER BY expires_at LIMIT 200`, s.now())
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	var errs []error
	n := 0
	for _, id := range ids {
		done := false
		err := s.DB.Tx(ctx, func(tx pgx.Tx) error {
			var st string
			if err := tx.QueryRow(ctx, `SELECT status::text FROM approvals WHERE id = $1 FOR UPDATE SKIP LOCKED`, id).Scan(&st); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return nil // being decided right now
				}
				return err
			}
			if st != "pending" {
				return nil
			}
			l, err := lock(ctx, tx, id)
			if err != nil {
				return err
			}
			done = true
			return expire(ctx, tx, l, id, s.now())
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("expire %s: %w", id, err))
			continue
		}
		if done {
			n++
		}
	}
	return n, errors.Join(errs...)
}

// Sweep runs SweepOnce every interval until ctx ends.
func (s *Service) Sweep(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := s.SweepOnce(ctx); err != nil {
				s.logger().Error("approval sweep", "err", err)
			} else if n > 0 {
				s.logger().Info("approvals expired", "count", n)
			}
		}
	}
}
