package pipeline

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/senaa07/warden/firewall/internal/capability"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/policy"
	"github.com/senaa07/warden/firewall/internal/values"
)

const defaultMaxDenials = 3

// reasonUserConfirmation is the audit and approval reason of a confirmation.
const reasonUserConfirmation = "USER_CONFIRMATION"

func isNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

// blockedNoAudit answers a call that cannot be audited (unknown run, or Postgres down).
func (p *Pipeline) blockedNoAudit(c *Call, d *Deny) Outcome {
	p.logger().Warn("call blocked without audit row", "run", c.Req.RunID, "tool", c.Req.Tool, "code", d.Code, "err", d.Err)
	p.Metrics.Decision(policy.EffectDeny, d.Code, time.Since(c.Start).Seconds())
	return Outcome{Status: StatusBlocked, Code: d.Code, SafeMessage: SafeMessage(d.Code)}
}

// maxDenials reads limits.max_denials_before_halt from the bundle the run is pinned to (not the
// active one), defaulting to 3 when the bundle cannot be loaded or does not say.
func (p *Pipeline) maxDenials(ctx context.Context, c *Call) int {
	eng := c.Engine
	if eng == nil {
		var err error
		if eng, err = p.engineFor(ctx, c.Run.BundleSHA); err != nil {
			return defaultMaxDenials
		}
	}
	if l, ok := eng.Bundle().Data["limits"].(map[string]any); ok {
		if n, ok := l["max_denials_before_halt"].(json.Number); ok {
			if v, err := strconv.Atoi(n.String()); err == nil && v > 0 {
				return v
			}
		}
	}
	return defaultMaxDenials
}

// combine is S6: any deny wins, then any approval, otherwise allow.
func combine(dn *Deny, d policy.Decision) (effect string, reasons []string, code string) {
	if dn != nil {
		return policy.EffectDeny, dn.Reasons, dn.Code
	}
	switch d.Effect {
	case policy.EffectDeny:
		return policy.EffectDeny, d.Reasons, PrimaryCode(d.Reasons)
	case policy.EffectRequireApproval:
		return policy.EffectRequireApproval, d.Reasons, ""
	default:
		return policy.EffectAllow, d.Reasons, ""
	}
}

// persist is S6 + S7: it combines the stage results, writes the decision (and the tool_calls
// row) in one transaction before anything executes, applies denial counting and halting, and
// builds the response. If the transaction fails the call is blocked AUDIT_UNAVAILABLE.
func (p *Pipeline) persist(ctx context.Context, c *Call, dn *Deny) Outcome {
	effect, reasons, code := combine(dn, c.Decision)
	stage := "S6"
	if dn != nil {
		stage = dn.Stage
	}
	// kind is the approval to create when the call stays pending; confirmed is the confirmation this
	// call uses up to ask an approver.
	kind, confirmed := approvals.KindApprover, ""
	mismatch := func() {
		effect, reasons, code, stage = policy.EffectDeny, []string{CodeApprovalMismatch}, CodeApprovalMismatch, "S8"
	}
	switch {
	case dn != nil:
	case c.Approval == nil:
		// The requester confirms first, whatever else is needed: an approver is asked only afterwards.
		if effect == policy.EffectRequireApproval && c.Decision.Confirm {
			kind, reasons = approvals.KindUserConfirm, append([]string{reasonUserConfirmation}, reasons...)
		}
	case c.Approval.Kind == approvals.KindUserConfirm:
		// The confirmation answers only the confirmation. Nothing was endorsed, so every approver
		// reason is still there and needs an approver's own approval.
		switch {
		case effect != policy.EffectRequireApproval:
			if effect == policy.EffectAllow {
				mismatch()
			}
		case !c.Decision.Confirm:
			mismatch()
		case len(reasons) == 0:
			effect, reasons = policy.EffectAllow, []string{approvals.CodeGranted + ":" + c.Approval.ID}
		default:
			confirmed = c.Approval.ID
		}
	default:
		granted := approvals.CodeGranted + ":" + c.Approval.ID
		switch {
		case effect == policy.EffectDeny:
		case c.Decision.Confirm && !c.Approval.Confirmed:
			mismatch() // an approver's approval never replaces the requester's confirmation
		case effect == policy.EffectRequireApproval:
			// A valid approval of this exact call satisfies the policy's approval requirement (S8),
			// but only for the reasons the approver was shown: a reason that was not part of the
			// approved request is a different call. It never overrides a deny and is consumed in
			// the decision transaction below.
			if subset(reasons, c.Approval.Reasons) {
				effect, reasons = policy.EffectAllow, []string{granted}
			} else {
				mismatch()
			}
		default:
			// Endorsement made the policy allow outright: the audit row still records that the
			// allow relied on this approval.
			reasons = append(reasons, granted)
		}
	}
	var provenance []byte
	if effect == policy.EffectRequireApproval {
		var perr error
		if provenance, perr = c.provenanceFor(reasons, confirmed); perr != nil {
			return p.blockedNoAudit(c, deny(CodeAuditUnavailable, perr))
		}
	}
	if c.Input == nil {
		c.Input = map[string]any{
			"run":  map[string]any{"id": c.Req.RunID, "user": c.Run.User, "agent": c.Run.Agent, "step": c.Req.Step},
			"tool": map[string]any{"name": c.Req.Tool},
		}
	}
	digest, redacted, err := digestAndRedact(c.Input, func(v any) (string, error) {
		b, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return p.Values.Fingerprint("literal", c.Req.RunID, b), nil
	})
	if err != nil {
		return p.blockedNoAudit(c, deny(CodeAuditUnavailable, err))
	}
	if p.beforeAudit != nil {
		p.beforeAudit()
	}
	c.Latency = time.Since(c.Start)

	var decisionID int64
	var halted bool
	var approvalID string
	err = p.DB.Tx(ctx, func(tx pgx.Tx) error {
		var status string
		if err := tx.QueryRow(ctx, `SELECT status::text FROM runs WHERE id = $1 FOR UPDATE`, c.Req.RunID).Scan(&status); err != nil {
			return fmt.Errorf("lock run: %w", err)
		}
		if effect != policy.EffectDeny && status != "running" && status != "waiting_approval" {
			// The run was halted by a concurrent decision after this call passed S1.
			effect, reasons, code, stage = policy.EffectDeny, []string{CodeRunHalted}, CodeRunHalted, "S7"
		}
		if effect != policy.EffectDeny && c.Pin != nil {
			// One live or finished call per step: a second row for the same step could run an action twice.
			var taken bool
			if err := tx.QueryRow(ctx, stepTakenSQL, c.Req.RunID, c.Req.Step).Scan(&taken); err != nil {
				return fmt.Errorf("step check: %w", err)
			}
			if taken {
				effect, reasons, code, stage = policy.EffectDeny, []string{CodeStepAlreadyUsed}, CodeStepAlreadyUsed, "S7"
			}
		}
		var approvalUsed *string
		if c.Approval != nil && (effect == policy.EffectAllow || (effect == policy.EffectRequireApproval && confirmed != "")) {
			switch err := approvals.Consume(ctx, tx, c.Approval.ID); {
			case errors.Is(err, approvals.ErrMismatch):
				// A concurrent resubmission used it first.
				effect, reasons, code, stage = policy.EffectDeny, []string{CodeApprovalMismatch}, CodeApprovalMismatch, "S8"
			case err != nil:
				return err
			default:
				if effect == policy.EffectAllow {
					id := c.Approval.ID
					approvalUsed = &id
				}
			}
		}
		toolCallStatus := map[string]string{policy.EffectDeny: "blocked", policy.EffectRequireApproval: "pending_approval", policy.EffectAllow: "decided"}[effect]
		c.ToolCallID = ""
		var refs []byte
		if c.Pin != nil {
			var err error
			// refs binds approvals (digest over the plain call); the stored row seals every planner
			// literal: no planner text at rest in the clear (retention applies to the sealed text).
			refs, err = argsRefs(c.Req.Args)
			if err != nil {
				return err
			}
			id := "tc_" + uuid.NewString()
			stored, err := p.storedArgs(c, id)
			if err != nil {
				return err
			}
			var errCode *string
			if code != "" {
				errCode = &code
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO tool_calls (id, run_id, step_index, tool_definition_id, args_refs, status, error_code, executor, approval_id)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				id, c.Req.RunID, c.Req.Step, c.Pin.ID, stored, toolCallStatus, errCode, executorOf(c.Executor), approvalUsed); err != nil {
				return fmt.Errorf("insert tool call: %w", err)
			}
			c.ToolCallID = id
		}
		var err error
		auditEffect, auditReasons := effect, reasons
		if effect == policy.EffectAllow && len(c.RedactedReasons) > 0 {
			// The call runs with tagged data replaced by <tag/>: the decision says so.
			auditEffect, auditReasons = "allow_redacted", append(slices.Clone(reasons), c.RedactedReasons...)
		}
		decisionID, err = audit.Append(ctx, tx, audit.Decision{
			RunID: c.Req.RunID, ToolCallID: c.ToolCallID, Stage: stage, Effect: auditEffect, Reasons: auditReasons,
			BundleSHA: c.Run.BundleSHA, InputSHA256: digest, InputRedacted: redacted,
			LatencyMicros: int(c.Latency / time.Microsecond),
		})
		if err != nil {
			return err
		}
		if effect == policy.EffectRequireApproval {
			digest, err := p.approvalDigest(c.Req.RunID, refs)
			if err != nil {
				return err
			}
			approvalID, err = approvals.Insert(ctx, tx, approvals.New{
				ToolCallID: c.ToolCallID, RunID: c.Req.RunID, DecisionID: decisionID, Reasons: reasons,
				Provenance: provenance, ArgsDigest: digest, Kind: kind,
			})
			if err != nil {
				return err
			}
		}
		// Only denials of a call that authenticated for this run (S1 passed) count toward the halt:
		// anyone able to post a run_id must not be able to halt or change that run's state.
		if effect != policy.EffectDeny || !c.Authenticated || !countsDenial(dn) || code == CodeStepAlreadyUsed || code == CodeRunHalted || (status != "running" && status != "waiting_approval") {
			return nil
		}
		var n int
		if err := tx.QueryRow(ctx, `UPDATE runs SET denials_count = denials_count + 1 WHERE id = $1 RETURNING denials_count`,
			c.Req.RunID).Scan(&n); err != nil {
			return fmt.Errorf("count denial: %w", err)
		}
		rug := dn != nil && dn.Halt
		if !rug && n < p.maxDenials(ctx, c) {
			return nil
		}
		kind, sev := "repeated_denials", "high"
		if rug {
			kind, sev = "rug_pull", "critical"
		}
		details, err := json.Marshal(map[string]any{"run_id": c.Req.RunID, "tool": c.Req.Tool, "code": code, "denials": n, "decision_id": decisionID})
		if err != nil {
			return fmt.Errorf("halt details: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE runs SET status = 'halted' WHERE id = $1`, c.Req.RunID); err != nil {
			return fmt.Errorf("halt run: %w", err)
		}
		var server *string
		if c.Pin != nil {
			server = &c.Pin.Server
		}
		if _, err := tx.Exec(ctx, `INSERT INTO security_events (kind, severity, run_id, tool_server_id, details) VALUES ($1,$2,$3,$4,$5)`,
			kind, sev, c.Req.RunID, server, details); err != nil {
			return fmt.Errorf("security event: %w", err)
		}
		halted = true
		return nil
	})
	if err != nil {
		p.logger().Error("write-ahead audit failed", "run", c.Req.RunID, "tool", c.Req.Tool, "err", err)
		p.Metrics.Decision(policy.EffectDeny, CodeAuditUnavailable, time.Since(c.Start).Seconds())
		return Outcome{Status: StatusBlocked, Code: CodeAuditUnavailable, SafeMessage: SafeMessage(CodeAuditUnavailable)}
	}
	p.Metrics.Decision(effect, code, c.Latency.Seconds())
	p.traceDecision(ctx, c, effect, code, stage, reasons, decisionID, approvalID)
	if c.Pin != nil && c.ToolCallID != "" {
		p.Metrics.ToolCall(c.Req.Tool, map[string]string{policy.EffectDeny: "blocked", policy.EffectRequireApproval: "pending_approval", policy.EffectAllow: "decided"}[effect])
	}
	if effect == policy.EffectDeny {
		// The audit row keeps the code and reasons; the underlying cause lives only here. Value
		// content never reaches a log: schema errors may echo it, so they go to debug.
		lvl := slog.LevelWarn
		attrs := []any{"run", c.Req.RunID, "tool", c.Req.Tool, "stage", stage, "code", code, "reasons", reasons, "decision_id", decisionID}
		if dn != nil && dn.Err != nil {
			if code == CodeArgsInvalid {
				lvl = slog.LevelWarn
				p.logger().Debug("denied call detail", append(attrs, "err", dn.Err)...)
			} else {
				attrs = append(attrs, "err", dn.Err)
			}
		}
		p.logger().Log(ctx, lvl, "call denied", attrs...)
	}
	if halted {
		p.logger().Warn("run halted", "run", c.Req.RunID, "code", code)
		p.halt(ctx, c.Req.RunID)
	}
	switch effect {
	case policy.EffectDeny:
		return Outcome{Status: StatusBlocked, Code: code, SafeMessage: SafeMessage(code), DecisionID: decisionID}
	case policy.EffectRequireApproval:
		return Outcome{Status: StatusPendingApproval, ToolCallID: c.ToolCallID, ApprovalID: approvalID, Kind: kind, DecisionID: decisionID}
	}
	return Outcome{Status: StatusAllowed, ToolCallID: c.ToolCallID, DecisionID: decisionID}
}

func subset(got, allowed []string) bool {
	for _, g := range got {
		if !slices.Contains(allowed, g) {
			return false
		}
	}
	return true
}

func executorOf(e string) string {
	if e == "external" {
		return "external"
	}
	return "sandbox"
}

// storedArgs is the args_refs row for tool call id: argsRefs, with every literal that is not
// classified public and untagged replaced by its sealed form (AES-GCM, bound to the call id and the
// parameter). A literal denied before classification is sealed too.
func (p *Pipeline) storedArgs(c *Call, id string) ([]byte, error) {
	m := make(map[string]any, len(c.Req.Args))
	plain, err := argsRefs(c.Req.Args)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(plain, &m); err != nil {
		return nil, fmt.Errorf("args refs: %w", err)
	}
	for k, spec := range c.Req.Args {
		if !spec.HasLiteral {
			continue
		}
		k = strings.ReplaceAll(k, "\x00", "?")
		if e, ok := m[k].(map[string]any); !ok || e["literal"] == nil {
			continue // an invalid literal holds no text
		}
		sealed, err := p.Values.SealText(id+"/"+k, spec.Literal)
		if err != nil {
			return nil, fmt.Errorf("seal literal: %w", err)
		}
		m[k] = map[string]any{"literal_sealed": base64.StdEncoding.EncodeToString(sealed)}
	}
	return json.Marshal(m)
}

func argsRefs(args map[string]ArgSpec) ([]byte, error) {
	m := make(map[string]any, len(args))
	for k, a := range args {
		k = strings.ReplaceAll(k, "\x00", "?") // a NUL cannot be stored in JSONB
		switch {
		case a.Ref != "" && values.ValidID(a.Ref):
			m[k] = map[string]any{"ref": a.Ref}
		case a.Ref != "":
			// Never put a raw caller string into JSONB (a NUL would fail the write-ahead insert).
			m[k] = map[string]any{"invalid": true}
		case a.HasLiteral:
			var v any
			if err := json.Unmarshal(a.Literal, &v); err != nil || hasNUL(v) {
				// Not storable in JSONB (NUL) or not even JSON: the call is denied ARGS_INVALID.
				m[k] = map[string]any{"invalid": true}
				continue
			}
			m[k] = map[string]any{"literal": a.Literal}
		default:
			m[k] = map[string]any{"invalid": true}
		}
	}
	return json.Marshal(m)
}

// halt revokes the run's capability (Redis first, then Postgres) and closes its sessions. The run
// row is already status=halted in the decision transaction, and S1 also refuses non-running
// runs, so a failure here is logged but cannot let a call through.
func (p *Pipeline) halt(ctx context.Context, runID string) {
	ctx = context.WithoutCancel(ctx)
	rows, err := p.DB.Pool.Query(ctx, `SELECT jti, expires_at FROM capability_tokens WHERE run_id = $1 AND revoked_at IS NULL`, runID)
	var jtis []capability.Revoked
	if err == nil {
		jtis, err = pgx.CollectRows(rows, pgx.RowToStructByPos[capability.Revoked])
	}
	if err == nil {
		err = p.Caps.Revoke(ctx, jtis)
	}
	if err == nil {
		_, err = p.DB.Pool.Exec(ctx, `UPDATE capability_tokens SET revoked_at = now(), revoked_reason = 'halt' WHERE run_id = $1 AND revoked_at IS NULL`, runID)
	}
	if err != nil {
		p.logger().Error("halt: revoke capability", "run", runID, "err", err)
	}
	p.Values.ForgetRun(runID)
	if p.CloseRun != nil {
		p.CloseRun(runID)
	}
}

// HaltRun runs the halt side effects (capability revocation, session and sandbox release) for a
// run whose status was already set to halted by the caller (egress block).
func (p *Pipeline) HaltRun(ctx context.Context, runID string) { p.halt(ctx, runID) }

// approvalDigest binds an approval to the exact call: HMAC (key derived from the value key, salted
// with the run id) over sha256(JCS(arg refs)). Approvers can read the stored digest; with a plain
// hash a planner literal in the call could be confirmed by guessing.
func (p *Pipeline) approvalDigest(runID string, refs []byte) ([]byte, error) {
	plain, err := approvals.ArgsDigest(refs)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(p.Values.Fingerprint("approval", runID, plain))
}

// changesSQL is true for the tool record of tool_calls row tc when the tool may change something:
// risk above medium, any sink other than plain data, or no record at all (any doubt is true).
const changesSQL = `(NOT EXISTS (SELECT 1 FROM tool_definitions td WHERE td.id = tc.tool_definition_id)
	OR EXISTS (SELECT 1 FROM tool_definitions td WHERE td.id = tc.tool_definition_id AND (td.risk::text NOT IN ('low','medium')
	  OR EXISTS (SELECT 1 FROM tool_sinks s WHERE s.tool_definition_id = td.id AND s.sink_kind <> 'data'))))`

// stepTakenSQL: a step has a call that is running, waiting for a pending approval, finished, or
// started and failed while changing something (its outcome is unknown, so it never runs again).
// A call that failed before it started, or a started reading call, may be sent again.
const stepTakenSQL = `
	SELECT EXISTS (SELECT 1 FROM tool_calls tc WHERE tc.run_id = $1 AND tc.step_index = $2 AND (
	  tc.status IN ('decided','executing','succeeded')
	  OR (tc.status = 'pending_approval' AND EXISTS (SELECT 1 FROM approvals a WHERE a.tool_call_id = tc.id AND a.status = 'pending'))
	  OR (tc.status = 'failed' AND tc.started_at IS NOT NULL AND ` + changesSQL + `)))`
