package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/literals"
	"github.com/senaa07/warden/firewall/internal/mcpclient"
	"github.com/senaa07/warden/firewall/internal/policy"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/sandboxclient"
	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/telemetry"
	"github.com/senaa07/warden/firewall/internal/values"
)

// Pins is the registry as the pipeline uses it (pin cache + per-call live check, proposal 1).
type Pins interface {
	Pinned(toolName string) (*registry.Definition, bool)
	CheckLive(ctx context.Context, sess registry.Lister, toolName string) error
}

// Executor runs an allowed call (S9/S10). Task 6 implements it; it is called only after the
// decision row is committed, and never for blocked or pending calls.
type Executor interface {
	Execute(ctx context.Context, c *Call, decisionID int64) (Outcome, error)
}

// Pipeline decides tool calls. All fields except Exec, Log and CloseRun are required.
type Pipeline struct {
	DB     *store.DB
	Caps   *capability.Service
	Pins   Pins
	Values *values.Store
	Policy *policy.Holder
	// Bundles loads the bundle a run is pinned to when it is not the active one (pin-per-run).
	Bundles BundleLoader
	// Sessions returns the run's live MCP session for a server (nil Lister on error).
	Sessions func(ctx context.Context, runID, server string) (registry.Lister, error)
	// Annotated reports whether the registry has a source annotation for the tool.
	Annotated func(tool string) bool
	// ServerExecutor returns the registered executor ("sandbox" or "external") of a server; nil
	// means sandbox. The request's executor field may only repeat it.
	ServerExecutor func(server string) string
	Exec           Executor
	// CloseRun closes a run's MCP sessions when it is halted (optional).
	CloseRun func(runID string)
	Log      *slog.Logger
	// Metrics and Tracer are optional (S11): nil Metrics records nothing, nil Tracer uses the
	// global OpenTelemetry provider.
	Metrics *telemetry.Metrics
	Tracer  trace.Tracer

	// Literals classifies planner literals (rules + local model). Nil means unconfigured: every
	// literal is labelled internal + unclassified (fail closed).
	Literals *literals.Classifier

	litBundles sync.Map // bundle sha -> literals.Bundle
	schemas    sync.Map // definition id -> *jsonschema.Resolved
	sinks      sync.Map // definition id -> []sinkSpec
	engOnce    sync.Once
	engines    *engineCache
	// beforeAudit is a test hook run just before the write-ahead transaction.
	beforeAudit func()
}

func (p *Pipeline) logger() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}

// Decide runs S1-S7 for one tool call and, when allowed and an Executor is set, executes it.
// S0 (service token) is the HTTP middleware's job. Every failure is a blocked outcome; no error
// path returns allowed.
func (p *Pipeline) Decide(ctx context.Context, req Request, token string) Outcome {
	dctx, span := p.tracer().Start(ctx, "policy.decision")
	out, c := p.decide(dctx, req, token)
	// the caller chose these strings: the tool shows only once the registry knows it, both cleaned
	span.SetAttributes(attribute.String("warden.run_id", telemetry.Clean(req.RunID, 64)), attribute.String("warden.tool", toolOf(c)), attribute.String("warden.status", out.Status), attribute.String("warden.code", out.Code),
		attribute.Int64("warden.decision_id", out.DecisionID))
	if out.Status == StatusBlocked {
		span.SetStatus(codes.Error, out.Code)
	}
	span.End() // the decision span ends before execution, which has its own span
	if out.Status == StatusAllowed && p.Exec != nil && (c.Executor == "sandbox" || c.Executor == "pyexec") {
		// S9/S10, strictly after the decision row is committed. A failure is the executor's to
		// audit (tool_calls) and is never retried here.
		res, err := p.Exec.Execute(ctx, c, out.DecisionID)
		if err != nil {
			p.logger().Error("execution failed", "run", req.RunID, "tool", req.Tool, "err", err)
			return Outcome{Status: StatusFailed, Code: CodeExecutionFailed, SafeMessage: SafeMessage(CodeExecutionFailed), ToolCallID: out.ToolCallID, DecisionID: out.DecisionID}
		}
		return res
	}
	return out
}

func (p *Pipeline) tracer() trace.Tracer {
	if p.Tracer != nil {
		return p.Tracer
	}
	return otel.Tracer("github.com/senaa07/warden/firewall")
}

// decide runs S1-S7 and returns the outcome with the call state the executor needs.
func (p *Pipeline) decide(ctx context.Context, req Request, token string) (Outcome, *Call) {
	c := &Call{Req: req, Token: token, Start: time.Now(), Executor: "sandbox"}
	if server, _, ok := strings.Cut(req.Tool, "."); ok && p.ServerExecutor != nil {
		if e := p.ServerExecutor(server); e == "external" || e == "pyexec" {
			c.Executor = e
		}
	}
	if d := p.loadRun(ctx, c); d != nil {
		return p.blockedNoAudit(c, d), c
	}
	stages := []struct {
		name string
		fn   func(context.Context, *Call) *Deny
	}{
		{"S1", p.stageS1}, {"S2", p.stageS2}, {"S3", p.stageS3}, {"S4", p.stageS4}, {"S8", p.stageApproval}, {"S5", p.stageS5},
	}
	for _, s := range stages {
		if d := s.fn(ctx, c); d != nil {
			if d.PendingApproval != "" {
				return Outcome{Status: StatusPendingApproval, ToolCallID: d.PendingToolCall, ApprovalID: d.PendingApproval, Kind: d.PendingKind}, c
			}
			d.Stage = s.name
			return p.persist(ctx, c, d), c
		}
	}
	// Tag redactions are prepared here (a failure denies the call, audited) and applied only if the
	// final decision turns out to be an allow.
	if c.Decision.Effect != policy.EffectDeny {
		if err := p.applyRedactions(ctx, c); err != nil {
			code := CodeValueUnavailable
			switch {
			case c.Executor == "external":
				code = CodeTagRedactionUnsupported
			case errors.Is(err, errRedactionFailed):
				code = CodeTagRedactionFailed
			case errors.Is(err, errRedactionBad):
				code = CodePDPUnavailable // a policy that returns a broken redaction is a broken decision
			}
			d := deny(code, err)
			d.Stage = "S6"
			return p.persist(ctx, c, d), c
		}
	}
	return p.persist(ctx, c, nil), c
}

// loadRun resolves run_id (S0 tail). An unknown run cannot be audited (the chain is keyed by a
// runs row), so it is the one denial without an audit row.
func (p *Pipeline) loadRun(ctx context.Context, c *Call) *Deny {
	if c.Req.RunID == "" || c.Req.Tool == "" {
		return deny(CodeArgsInvalid, errors.New("run_id and tool are required"))
	}
	err := p.DB.Pool.QueryRow(ctx, `SELECT agent_id, user_id, status::text, policy_bundle_sha, ended_at IS NOT NULL FROM runs WHERE id = $1`,
		c.Req.RunID).Scan(&c.Run.Agent, &c.Run.User, &c.Run.Status, &c.Run.BundleSHA, &c.Run.Ended)
	switch {
	case isNoRows(err):
		return deny(CodeRunNotFound, err)
	case err != nil:
		return deny(CodeAuditUnavailable, err)
	}
	return nil
}

// stageS1 verifies the capability token exactly once (it increments the call budget).
func (p *Pipeline) stageS1(ctx context.Context, c *Call) *Deny {
	if c.Token == "" {
		return deny(CodeCapabilityInvalid, errors.New("no capability token"))
	}
	// An ended run's tokens are dead whatever Redis says (End revoked them, and a revocation written
	// under an older scheme must not be needed). Checked before Verify so it spends no budget.
	if c.Run.Ended {
		return deny(capability.CodeRevoked, errors.New("run has ended"))
	}
	claims, err := p.Caps.Verify(ctx, c.Token, c.Req.RunID)
	if err != nil {
		code := capability.CodeOf(err)
		if code == "" {
			code = CodeCapabilityInvalid
		}
		return deny(code, err)
	}
	if claims.AgentID != c.Run.Agent || claims.UserID != c.Run.User {
		return deny(CodeCapabilityInvalid, errors.New("token agent/user does not match the run"))
	}
	c.Claims = claims
	c.Authenticated = true
	// A disabled user stops at the next call, not when the token runs out.
	var on bool
	if err := p.DB.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM principals WHERE id = $1 AND kind = 'user' AND disabled_at IS NULL)`, c.Run.User).Scan(&on); err != nil {
		return deny(CodeAuditUnavailable, err)
	}
	if !on {
		return deny(capability.CodeRevoked, errors.New("the run's user is disabled"))
	}
	if c.Run.Status != "running" && c.Run.Status != "waiting_approval" {
		return deny(CodeRunHalted, errors.New("run status "+c.Run.Status))
	}
	return nil
}

// stageS2 checks the registry: the pin cache, then a live tools/list on the run's session, so a
// definition changed since approval is caught before anything runs (proposal 1).
func (p *Pipeline) stageS2(ctx context.Context, c *Call) *Deny {
	server, _, ok := strings.Cut(c.Req.Tool, ".")
	if !ok || server == "" {
		return deny(CodeToolUnknown, errors.New("tool name is not <server>.<tool>"))
	}
	c.Pin, _ = p.Pins.Pinned(c.Req.Tool)
	sess, err := p.Sessions(ctx, c.Req.RunID, server)
	if err != nil || sess == nil {
		if errors.Is(err, mcpclient.ErrUnknownServer) {
			return deny(CodeToolUnknown, err) // no such server in the registry: a policy answer
		}
		// A session that cannot be opened is an infrastructure failure, not a verdict on the tool.
		if errors.Is(err, sandboxclient.ErrUnavailable) {
			return deny(CodeSandboxUnavailable, err)
		}
		return deny(CodeRegistryUnavail, err)
	}
	switch err := p.Pins.CheckLive(ctx, sess, c.Req.Tool); {
	case errors.Is(err, registry.ErrDefinitionChanged):
		d := deny(CodeToolChanged, err)
		d.Halt = true
		return d
	case errors.Is(err, registry.ErrNotApproved):
		return deny(CodeToolUnknown, err)
	case err != nil:
		return deny(CodeRegistryUnavail, err)
	}
	pin, ok := p.Pins.Pinned(c.Req.Tool)
	if !ok {
		return deny(CodeToolUnknown, errors.New("no approved pin"))
	}
	c.Pin = pin
	if c.Sinks, err = p.sinksFor(ctx, pin.ID); err != nil {
		return deny(CodeRegistryUnavail, err)
	}
	return nil
}

func (p *Pipeline) sinksFor(ctx context.Context, defID string) ([]sinkSpec, error) {
	if v, ok := p.sinks.Load(defID); ok {
		return v.([]sinkSpec), nil
	}
	rows, err := p.DB.Pool.Query(ctx, `
		SELECT param_path, sink_kind, COALESCE(requires_integrity::text, '')
		FROM tool_sinks WHERE tool_definition_id = $1 ORDER BY param_path`, defID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []sinkSpec{}
	for rows.Next() {
		var s sinkSpec
		if err := rows.Scan(&s.Param, &s.Kind, &s.RequiresIntegrity); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	p.sinks.Store(defID, out)
	return out, nil
}
