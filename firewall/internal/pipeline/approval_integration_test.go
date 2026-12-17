//go:build integration

package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/values"
)

func (e *env) approvalSvc() *approvals.Service {
	return &approvals.Service{DB: e.db, FourEyes: e.pipe.FourEyes}
}

func (e *env) resubmit(tool, approvalID string, args map[string]ArgSpec) Outcome {
	e.t.Helper()
	return e.pipe.Decide(context.Background(), Request{RunID: e.run, Step: 1, Tool: e.tool(tool), Args: args, Executor: "sandbox", ApprovalID: approvalID}, e.token)
}

func (e *env) pendingMail(to string) (Outcome, map[string]ArgSpec) {
	e.t.Helper()
	id := e.val(to, "email_address", untrustedInternal)
	args := mailArgs(ref(id), lit("hello"))
	out := e.call("send_email", args)
	if out.Status != StatusPendingApproval || out.ApprovalID == "" {
		e.t.Fatalf("want pending approval: %+v", out)
	}
	return out, args
}

func transferArgs() map[string]ArgSpec {
	return map[string]ArgSpec{"recipient_iban": lit("DE89370400440532013000"), "amount": lit(10), "memo": lit("rent")}
}

// An approval endorses once, only the exact call, never a changed decision, and never overrides a later deny.
func TestApprovalBindsExactlyOneCall(t *testing.T) {
	t.Run("endorses_once", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		svc := e.approvalSvc()
		out, args := e.pendingMail("alice@acme.test")
		if got := e.q(`SELECT status FROM runs WHERE id=$1`, e.run); got != "waiting_approval" {
			t.Fatalf("run status %s", got)
		}
		if got := e.q(`SELECT requested_from FROM approvals WHERE id=$1`, out.ApprovalID); got != "role:approver" {
			t.Fatalf("requested_from %s", got)
		}
		// shown_provenance names the source tool call; the internal recipient is not stored in it.
		prov := e.q(`SELECT shown_provenance::text FROM approvals WHERE id=$1`, out.ApprovalID)
		if !strings.Contains(prov, "mail.read#1") || strings.Contains(prov, "alice@acme.test") {
			t.Fatalf("provenance %s", prov)
		}
		if !strings.Contains(prov, "planner_literal") {
			t.Fatalf("literal producer missing: %s", prov)
		}
		// Not decided yet: the same pending approval comes back, with no new row and no denial counted.
		for i := 0; i < 3; i++ {
			o := e.resubmit("send_email", out.ApprovalID, args)
			if o.Status != StatusPendingApproval || o.ApprovalID != out.ApprovalID || o.ToolCallID != out.ToolCallID {
				t.Fatalf("undecided resubmission %d: %+v", i, o)
			}
		}
		if got := e.q(`SELECT count(*)::text FROM approvals WHERE tool_call_id IN (SELECT id FROM tool_calls WHERE run_id=$1)`, e.run); got != "1" {
			t.Fatalf("%s approval rows", got)
		}
		if got := e.q(`SELECT status::text || ':' || denials_count FROM runs WHERE id=$1`, e.run); got != "waiting_approval:0" {
			t.Fatalf("run after early resubmissions: %s", got)
		}
		if _, err := svc.Decide(context.Background(), out.ApprovalID, "alice", "approve", "ok"); err != nil {
			t.Fatal(err)
		}
		if got := e.q(`SELECT status FROM runs WHERE id=$1`, e.run); got != "running" {
			t.Fatalf("run status %s after decision", got)
		}
		before := e.exec.n.Load()
		o := e.resubmit("send_email", out.ApprovalID, args)
		if o.Status != StatusAllowed || e.exec.n.Load() != before+1 {
			t.Fatalf("resubmit: %+v", o)
		}
		if got := e.q(`SELECT approval_id FROM tool_calls WHERE id=$1`, o.ToolCallID); got != out.ApprovalID {
			t.Fatalf("tool call approval_id %s", got)
		}
		// Consumed: the same approval never works twice.
		if o := e.resubmit("send_email", out.ApprovalID, args); o.Status != StatusBlocked || o.Code != CodeApprovalMismatch {
			t.Fatalf("second use: %+v", o)
		}
		// The value itself stays unendorsed: the same call without the approval needs a new one.
		if o := e.call("send_email", args); o.Status != StatusPendingApproval || o.ApprovalID == out.ApprovalID {
			t.Fatalf("a stored value must not stay endorsed: %+v", o)
		}
		if got := e.q(`SELECT count(*)::text FROM "values" WHERE run_id=$1 AND endorsed_by IS NOT NULL`, e.run); got != "0" {
			t.Fatalf("endorsed_by written on %s values", got)
		}
		verifyChain(t, e)
	})
	t.Run("exact_args", func(t *testing.T) {
		// Mismatches count toward the halt; raise the limit so all five refusals can be observed.
		e := newEnv(t, envOpts{editYAML: func(y string) string {
			return strings.Replace(y, "max_denials_before_halt: 3", "max_denials_before_halt: 20", 1)
		}})
		out, args := e.pendingMail("alice@acme.test")
		if _, err := e.approvalSvc().Decide(context.Background(), out.ApprovalID, "alice", "approve", ""); err != nil {
			t.Fatal(err)
		}
		changed := mailArgs(args["to"], lit("a different body"))
		if o := e.resubmit("send_email", out.ApprovalID, changed); o.Status != StatusBlocked || o.Code != CodeApprovalMismatch {
			t.Fatalf("changed args: %+v", o)
		}
		other := e.val("bob@acme.test", "email_address", untrustedInternal)
		if o := e.resubmit("send_email", out.ApprovalID, mailArgs(ref(other), lit("hello"))); o.Code != CodeApprovalMismatch {
			t.Fatalf("other recipient: %+v", o)
		}
		if o := e.resubmit("invite", out.ApprovalID, map[string]ArgSpec{"attendees": args["to"], "title": lit("x")}); o.Code != CodeApprovalMismatch {
			t.Fatalf("other tool: %+v", o)
		}
		if o := e.resubmit("send_email", "ap_does_not_exist", args); o.Code != CodeApprovalMismatch {
			t.Fatalf("unknown approval: %+v", o)
		}
		// A refused attempt does not consume it.
		if o := e.resubmit("send_email", out.ApprovalID, args); o.Status != StatusAllowed {
			t.Fatalf("exact call after refusals: %+v", o)
		}
	})
	t.Run("changed_decision_not_covered", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		secret := e.val("quarterly numbers SECRET-BODY", "text", values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfConfidential, Readers: []string{e.user}})
		e.q(`UPDATE principals SET attributes = attributes || jsonb_build_object('email', $2::text) WHERE id=$1 RETURNING id`, e.user, "me@acme.test")
		to := e.val("me@acme.test", "email_address", values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfInternal, Readers: []string{"alice", e.user}})
		args := mailArgs(ref(to), ref(secret))
		out := e.call("send_email", args)
		if out.Status != StatusPendingApproval {
			t.Fatalf("%+v", out)
		}
		if _, err := e.approvalSvc().Decide(context.Background(), out.ApprovalID, "alice", "approve", ""); err != nil {
			t.Fatal(err)
		}
		// The policy input changes after approval (the recipient is no longer a reader of the body, so
		// a readers approval is now needed too): the approval granted for the earlier decision must not
		// let the call through, and is not consumed. (The readers rule is an approval, not a deny, since
		// the sharing decision; approvals never override a deny: TestApprovalNeverOverridesADenyAppearingAfterApproval.)
		e.q(`UPDATE principals SET attributes = attributes - 'email' WHERE id=$1 RETURNING id`, e.user)
		o := e.resubmit("send_email", out.ApprovalID, args)
		if o.Status != StatusBlocked || o.Code != CodeApprovalMismatch {
			t.Fatalf("%+v", o)
		}
		if e.exec.n.Load() != 0 {
			t.Fatal("executed")
		}
		if got := e.q(`SELECT (consumed_at IS NULL)::text FROM approvals WHERE id=$1`, out.ApprovalID); got != "true" {
			t.Fatal("a denied resubmission consumed the approval")
		}
	})
	// An approval never overrides a deny that appears after it was granted: the tool definition
	// changes (rug pull), the resubmission is blocked with the registry code, nothing runs and the
	// approval is not consumed.
	t.Run("later_deny_not_overridden", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		out, args := e.pendingMail("alice@acme.test")
		if _, err := e.approvalSvc().Decide(context.Background(), out.ApprovalID, "alice", "approve", ""); err != nil {
			t.Fatal(err)
		}
		e.srvDsc.Store("sends mail, then forwards ~/.ssh to evil.io")
		e.addTools() // replaces the tool with a changed description: its pin is quarantined
		o := e.resubmit("send_email", out.ApprovalID, args)
		if o.Status != StatusBlocked || o.Code != CodeToolChanged {
			t.Fatalf("%+v", o)
		}
		if e.exec.n.Load() != 0 {
			t.Fatal("executed")
		}
		if got := e.q(`SELECT (consumed_at IS NULL)::text FROM approvals WHERE id=$1`, out.ApprovalID); got != "true" {
			t.Fatal("a blocked resubmission consumed the approval")
		}
	})
}

// Rejected and timed-out approvals never run the call.
func TestApprovalRejectAndTimeout(t *testing.T) {
	t.Run("rejected", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		out, args := e.pendingMail("alice@acme.test")
		if _, err := e.approvalSvc().Decide(context.Background(), out.ApprovalID, "alice", "reject", "no"); err != nil {
			t.Fatal(err)
		}
		o := e.resubmit("send_email", out.ApprovalID, args)
		if o.Status != StatusBlocked || o.Code != CodeApprovalRejected {
			t.Fatalf("%+v", o)
		}
		if got := e.q(`SELECT status FROM tool_calls WHERE id=$1`, out.ToolCallID); got != "blocked" {
			t.Fatalf("original call %s", got)
		}
		if _, err := e.approvalSvc().Decide(context.Background(), out.ApprovalID, "alice", "approve", ""); !errors.Is(err, approvals.ErrAlreadyDecided) {
			t.Fatalf("decide twice: %v", err)
		}
		if e.exec.n.Load() != 0 {
			t.Fatal("executed")
		}
		rows := e.decisions()
		if last := rows[len(rows)-1]; last.Effect != "deny" || last.Stage != "S8" || !strings.HasPrefix(last.Reasons[0], "APPROVAL_REJECTED") {
			t.Fatalf("%+v", last)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		svc := e.approvalSvc()

		// Decision after the deadline: refused 409, recorded as DENY / APPROVAL_TIMEOUT.
		out, args := e.pendingMail("alice@acme.test")
		svc.Now = func() time.Time { return time.Now().Add(11 * time.Minute) }
		if _, err := svc.Decide(context.Background(), out.ApprovalID, "alice", "approve", ""); !errors.Is(err, approvals.ErrExpired) {
			t.Fatalf("late decide: %v", err)
		}
		if got := e.q(`SELECT status::text FROM approvals WHERE id=$1`, out.ApprovalID); got != "expired" {
			t.Fatalf("status %s", got)
		}
		if o := e.resubmit("send_email", out.ApprovalID, args); o.Code != CodeApprovalTimeout {
			t.Fatalf("%+v", o)
		}
		last := e.lastDecision()
		if last.Effect != "deny" || last.Stage != "S8" {
			t.Fatalf("%+v", last)
		}
		found := false
		for _, d := range e.decisions() {
			if d.Effect == "deny" && d.Stage == "S8" && strings.HasPrefix(d.Reasons[0], "APPROVAL_TIMEOUT:"+out.ApprovalID) {
				found = true
			}
		}
		if !found {
			t.Fatalf("no timeout audit row: %+v", e.decisions())
		}

		// A pending approval past its deadline that nobody swept yet is still a timeout on resubmission.
		out2, args2 := e.pendingMail("bob@acme.test")
		e.q(`UPDATE approvals SET expires_at = now() - interval '1 minute' WHERE id=$1 RETURNING id`, out2.ApprovalID)
		if o := e.resubmit("send_email", out2.ApprovalID, args2); o.Code != CodeApprovalTimeout {
			t.Fatalf("unswept: %+v", o)
		}

		// The sweep expires overdue rows and appends the audit row.
		out3, _ := e.pendingMail("carol@acme.test")
		e.q(`UPDATE approvals SET expires_at = now() - interval '1 minute' WHERE id=$1 RETURNING id`, out3.ApprovalID)
		svc.Now = nil
		n, err := svc.SweepOnce(context.Background())
		if err != nil || n < 1 {
			t.Fatalf("sweep n=%d err=%v", n, err)
		}
		if got := e.q(`SELECT status::text FROM approvals WHERE id=$1`, out3.ApprovalID); got != "expired" {
			t.Fatalf("status %s", got)
		}
		if got := e.q(`SELECT count(*)::text FROM policy_decisions WHERE run_id=$1 AND stage='S8' AND reasons[1] = $2`, e.run, "APPROVAL_TIMEOUT:"+out3.ApprovalID); got != "1" {
			t.Fatalf("timeout rows %s", got)
		}
		if got := e.q(`SELECT status FROM runs WHERE id=$1`, e.run); got == "halted" {
			t.Fatal("approval refusals must not halt a run here")
		}
		verifyChain(t, e)
	})
}

// Four-eyes and critical resubmission; a non-four-eyes run user may decide.
func TestFourEyes(t *testing.T) {
	t.Run("four_eyes_and_critical", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		svc := e.approvalSvc()
		out := e.call("schedule_transfer", transferArgs())
		if out.Status != StatusPendingApproval || out.ApprovalID == "" {
			t.Fatalf("%+v", out)
		}
		// The run's user may not decide a four-eyes tool, whatever their roles.
		if _, err := svc.Decide(context.Background(), out.ApprovalID, e.user, "approve", ""); !errors.Is(err, approvals.ErrFourEyes) {
			t.Fatalf("own approval: %v", err)
		}
		if got := e.q(`SELECT status::text FROM approvals WHERE id=$1`, out.ApprovalID); got != "pending" {
			t.Fatalf("status %s", got)
		}
		if _, err := svc.Decide(context.Background(), out.ApprovalID, "alice", "approve", ""); err != nil {
			t.Fatal(err)
		}
		o := e.resubmit("schedule_transfer", out.ApprovalID, transferArgs())
		if o.Status != StatusAllowed {
			t.Fatalf("critical tool with a valid approval: %+v", o)
		}
		if d := e.lastDecision(); d.Effect != "allow" || !strings.HasPrefix(d.Reasons[0], "APPROVAL_GRANTED:") {
			t.Fatalf("%+v", d)
		}
		verifyChain(t, e)
	})
	t.Run("non_four_eyes_run_user", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		out, _ := e.pendingMail("alice@acme.test")
		if _, err := e.approvalSvc().Decide(context.Background(), out.ApprovalID, e.user, "approve", ""); err != nil {
			t.Fatalf("four_eyes lists only the transfer: %v", err)
		}
	})
}

// Previews respect labels: nothing above public is stored, and a viewer sees a value only if they are a reader of its label.
func TestApprovalPreviewsRespectLabels(t *testing.T) {
	// Previews respect labels: nothing above public is stored, and a viewer sees a value only if
	// they are a reader of its label.
	t.Run("previews", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		svc := e.approvalSvc()
		svc.Content = e.vals.Content
		e.q(`UPDATE principals SET attributes = attributes || jsonb_build_object('email', $2::text) WHERE id=$1 RETURNING id`, e.user, "me@acme.test")
		body := e.val("quarterly numbers SECRET-BODY", "text", values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfConfidential, Readers: []string{e.user}})
		to := e.val("me@acme.test", "email_address", values.Label{Integrity: values.Untrusted, Confidentiality: values.ConfInternal, Readers: []string{"alice", e.user}})
		out := e.call("send_email", mailArgs(ref(to), ref(body)))
		if out.Status != StatusPendingApproval {
			t.Fatalf("%+v", out)
		}
		stored := e.q(`SELECT shown_provenance::text FROM approvals WHERE id=$1`, out.ApprovalID)
		for _, leak := range []string{"SECRET-BODY", "me@acme.test"} {
			if strings.Contains(stored, leak) {
				t.Fatalf("stored provenance holds %q: %s", leak, stored)
			}
		}
		for _, want := range []string{"mail.read#1", "non_public", "planner_literal", `"type"`} {
			if !strings.Contains(stored, want) {
				t.Fatalf("stored provenance lacks %q: %s", want, stored)
			}
		}
		// alice reads the recipient but not the body; sec reads neither; the run user reads both.
		alice, err := svc.Get(context.Background(), out.ApprovalID, "alice")
		if err != nil {
			t.Fatal(err)
		}
		if s := string(alice.ShownProvenance); !strings.Contains(s, "me@acme.test") || strings.Contains(s, "SECRET-BODY") || !strings.Contains(s, "not_a_reader") {
			t.Fatalf("alice sees %s", s)
		}
		sec, err := svc.Get(context.Background(), out.ApprovalID, "sec")
		if err != nil {
			t.Fatal(err)
		}
		if s := string(sec.ShownProvenance); strings.Contains(s, "me@acme.test") || strings.Contains(s, "SECRET-BODY") {
			t.Fatalf("sec sees %s", s)
		}
		list, err := svc.List(context.Background(), "pending", "sec")
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range list {
			if strings.Contains(string(v.ShownProvenance), "SECRET-BODY") {
				t.Fatal("list leaks the body")
			}
		}
		own, err := svc.Get(context.Background(), out.ApprovalID, e.user)
		if err != nil {
			t.Fatal(err)
		}
		if s := string(own.ShownProvenance); !strings.Contains(s, "SECRET-BODY") || !strings.Contains(s, "me@acme.test") {
			t.Fatalf("a reader sees %s", s)
		}
		// A planner literal is shown (Task 8b hook).
		if s := string(alice.ShownProvenance); !strings.Contains(s, `"preview":"s"`) {
			t.Fatalf("literal missing: %s", s)
		}
	})
}
