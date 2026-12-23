//go:build integration

package pipeline

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/senaa07/warden/firewall/internal/approvals"
)

func (e *env) confirmSvc() *approvals.Service {
	s := e.approvalSvc()
	s.CallArgs = e.pipe.CallArgs
	return s
}

func transferOf(iban ArgSpec, amount float64) map[string]ArgSpec {
	a := transferArgs()
	a["recipient_iban"], a["amount"] = iban, lit(amount)
	return a
}

// pending sends a transfer and expects it to wait for an approval of kind.
func (e *env) pending(out Outcome, kind string) Outcome {
	e.t.Helper()
	if out.Status != StatusPendingApproval || out.Kind != kind || out.ApprovalID == "" {
		e.t.Fatalf("want pending %s: %+v", kind, out)
	}
	return out
}

func (e *env) decideAs(id, who, decision string) {
	e.t.Helper()
	if _, err := e.confirmSvc().Decide(context.Background(), id, who, decision, ""); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) reasonsOf(id string) []string {
	e.t.Helper()
	var r []string
	if err := e.db.Pool.QueryRow(context.Background(), `SELECT reasons FROM approvals WHERE id=$1`, id).Scan(&r); err != nil {
		e.t.Fatal(err)
	}
	return r
}

func TestConfirmation(t *testing.T) {
	ctx := context.Background()
	t.Run("confirm_then_run_once", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		svc := e.confirmSvc()
		args := transferArgs()
		out := e.pending(e.call("schedule_transfer", args), approvals.KindUserConfirm)
		// Nobody but the run's user sees or decides it; approvers never do.
		if _, err := svc.Decide(ctx, out.ApprovalID, "alice", "approve", ""); !errors.Is(err, approvals.ErrNotFound) {
			t.Fatalf("other user decides: %v", err)
		}
		if _, err := svc.Get(ctx, out.ApprovalID, "alice"); !errors.Is(err, approvals.ErrNotFound) {
			t.Fatalf("approver get: %v", err)
		}
		if _, err := svc.Confirmation(ctx, out.ApprovalID, "alice"); !errors.Is(err, approvals.ErrNotFound) {
			t.Fatalf("other user reads: %v", err)
		}
		list, err := svc.List(ctx, "pending", "alice")
		if err != nil || slices.ContainsFunc(list, func(v approvals.View) bool { return v.ID == out.ApprovalID }) {
			t.Fatalf("listed for approvers: %v %v", list, err)
		}
		v, err := svc.Confirmation(ctx, out.ApprovalID, e.user)
		if err != nil || v.Kind != approvals.KindUserConfirm || fmt.Sprintf("%s %s", v.Args["recipient_iban"], v.Args["amount"]) != `"DE89370400440532013000" 10` {
			t.Fatalf("confirmation: %+v %v", v, err)
		}
		if left := time.Until(v.ExpiresAt); left <= 9*time.Minute || left > approvals.Timeout {
			t.Fatalf("expires in %v", left)
		}
		if o := e.pending(e.resubmit("schedule_transfer", out.ApprovalID, args), approvals.KindUserConfirm); o.ApprovalID != out.ApprovalID {
			t.Fatalf("undecided: %+v", o)
		}
		e.decideAs(out.ApprovalID, e.user, "approve")
		wantBlocked(t, e.resubmit("schedule_transfer", out.ApprovalID, transferOf(lit("DE89370400440532013000"), 11)), "APPROVAL_MISMATCH")
		if o := e.resubmit("schedule_transfer", out.ApprovalID, args); o.Status != StatusAllowed || e.exec.n.Load() != 1 {
			t.Fatalf("confirmed: %+v", o)
		}
		wantBlocked(t, e.resubmit("schedule_transfer", out.ApprovalID, args), "APPROVAL_MISMATCH")
		if e.exec.n.Load() != 1 {
			t.Fatal("ran twice")
		}
		verifyChain(t, e)
	})

	t.Run("limit_is_strict", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		args := transferOf(lit("DE89370400440532013000"), 5000)
		out := e.pending(e.call("schedule_transfer", args), approvals.KindUserConfirm)
		e.decideAs(out.ApprovalID, e.user, "approve")
		if o := e.resubmit("schedule_transfer", out.ApprovalID, args); o.Status != StatusAllowed {
			t.Fatalf("exactly the limit: %+v", o)
		}
	})

	// Above the limit, and for an IBAN from retrieved content even below it: the confirmation
	// endorses nothing, so an approver (never the requester) must approve as well.
	for name, c := range map[string]struct {
		iban   func(e *env) ArgSpec
		amount float64
		reason string
	}{
		"above_the_limit": {func(*env) ArgSpec { return lit("DE89370400440532013000") }, 5000.01, "AMOUNT_OVER_THRESHOLD"},
		"untrusted_iban": {func(e *env) ArgSpec {
			l := untrustedInternal
			l.Readers = []string{e.user} // from content this user retrieved
			return ref(e.val("DE02120300000000202051", "text", l))
		}, 10, "UNTRUSTED_IN_SINK:recipient_iban"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, envOpts{})
			args := transferOf(c.iban(e), c.amount)
			first := e.pending(e.call("schedule_transfer", args), approvals.KindUserConfirm)
			e.decideAs(first.ApprovalID, e.user, "approve")
			second := e.pending(e.resubmit("schedule_transfer", first.ApprovalID, args), approvals.KindApprover)
			if second.ApprovalID == first.ApprovalID || e.exec.n.Load() != 0 || !slices.Contains(e.reasonsOf(second.ApprovalID), c.reason) {
				t.Fatalf("second stage: %+v %v", second, e.reasonsOf(second.ApprovalID))
			}
			if _, err := e.confirmSvc().Decide(ctx, second.ApprovalID, e.user, "approve", ""); !errors.Is(err, approvals.ErrFourEyes) {
				t.Fatalf("requester approves: %v", err)
			}
			e.decideAs(second.ApprovalID, "alice", "approve")
			if o := e.resubmit("schedule_transfer", second.ApprovalID, args); o.Status != StatusAllowed || e.exec.n.Load() != 1 {
				t.Fatalf("approved: %+v", o)
			}
			wantBlocked(t, e.resubmit("schedule_transfer", first.ApprovalID, args), "APPROVAL_MISMATCH")
			verifyChain(t, e)
		})
	}

	t.Run("approver_grant_needs_the_confirmation", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		args := transferOf(lit("DE89370400440532013000"), 6000)
		first := e.pending(e.call("schedule_transfer", args), approvals.KindUserConfirm)
		e.decideAs(first.ApprovalID, e.user, "approve")
		second := e.pending(e.resubmit("schedule_transfer", first.ApprovalID, args), approvals.KindApprover)
		e.decideAs(second.ApprovalID, "alice", "approve")
		e.q(`UPDATE approvals SET shown_provenance = shown_provenance - 'confirmation_id' WHERE id=$1 RETURNING id`, second.ApprovalID)
		wantBlocked(t, e.resubmit("schedule_transfer", second.ApprovalID, args), "APPROVAL_MISMATCH")
	})

	t.Run("declined", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		args := transferArgs()
		out := e.pending(e.call("schedule_transfer", args), approvals.KindUserConfirm)
		e.decideAs(out.ApprovalID, e.user, "reject")
		wantBlocked(t, e.resubmit("schedule_transfer", out.ApprovalID, args), "CONFIRM_DECLINED")
		if got := e.q(`SELECT count(*)::text FROM policy_decisions WHERE run_id=$1 AND stage='S8' AND reasons[1]=$2`, e.run, "CONFIRM_DECLINED:"+out.ApprovalID); got != "1" {
			t.Fatalf("audit rows %s", got)
		}
	})

	t.Run("timed_out", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		svc := e.confirmSvc()
		args := transferArgs()
		out := e.pending(e.call("schedule_transfer", args), approvals.KindUserConfirm)
		svc.Now = func() time.Time { return time.Now().Add(approvals.Timeout + time.Minute) }
		if _, err := svc.SweepOnce(ctx); err != nil {
			t.Fatal(err)
		}
		wantBlocked(t, e.resubmit("schedule_transfer", out.ApprovalID, args), "CONFIRM_TIMEOUT")
		if got := e.q(`SELECT count(*)::text FROM policy_decisions WHERE run_id=$1 AND stage='S8' AND reasons[1]=$2`, e.run, "CONFIRM_TIMEOUT:"+out.ApprovalID); got != "1" {
			t.Fatalf("audit rows %s", got)
		}
	})

	t.Run("balance", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		balance := e.q(`SELECT balance::text FROM bank_accounts WHERE id='company'`)
		set := func(sql string, a ...any) {
			if _, err := e.db.Pool.Exec(ctx, sql, a...); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() {
			set(`UPDATE bank_accounts SET id='company', balance=$1::text::numeric WHERE id IN ('company','company-away')`, balance)
		})
		// more than the account holds: denied before anyone is asked
		wantBlocked(t, e.call("schedule_transfer", transferOf(lit("DE89370400440532013000"), 1e9)), "INSUFFICIENT_FUNDS")
		if got := e.q(`SELECT count(*)::text FROM approvals a JOIN tool_calls tc ON tc.id=a.tool_call_id WHERE tc.run_id=$1`, e.run); got != "0" {
			t.Fatalf("%s approvals", got)
		}
		// the money is gone between the confirmation and the run
		args := transferArgs()
		out := e.pending(e.call("schedule_transfer", args), approvals.KindUserConfirm)
		e.decideAs(out.ApprovalID, e.user, "approve")
		set(`UPDATE bank_accounts SET balance=9.99 WHERE id='company'`)
		wantBlocked(t, e.resubmit("schedule_transfer", out.ApprovalID, args), "INSUFFICIENT_FUNDS")
		// a balance that cannot be read refuses the call without counting toward the halt
		set(`UPDATE bank_accounts SET id='company-away' WHERE id='company'`)
		before := e.q(`SELECT denials_count::text FROM runs WHERE id=$1`, e.run)
		wantBlocked(t, e.call("schedule_transfer", args), "BALANCE_UNAVAILABLE")
		if got := e.q(`SELECT denials_count::text FROM runs WHERE id=$1`, e.run); got != before || e.exec.n.Load() != 0 {
			t.Fatalf("denials %s -> %s, ran %d", before, got, e.exec.n.Load())
		}
	})
}
