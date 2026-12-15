package pipeline

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/mcpclient"
	"github.com/senaa07/warden/firewall/internal/policy"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/store"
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
	Exec      Executor
	// CloseRun closes a run's MCP sessions when it is halted (optional).
	CloseRun func(runID string)
	Log      *slog.Logger

	schemas sync.Map // definition id -> *jsonschema.Resolved
	sinks   sync.Map // definition id -> []sinkSpec
	engOnce sync.Once
	engines *engineCache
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
	c := &Call{Req: req, Token: token, Start: time.Now()}
	if d := p.loadRun(ctx, c); d != nil {
		return p.blockedNoAudit(c, d)
	}
	stages := []struct {
		name string
		fn   func(context.Context, *Call) *Deny
	}{
		{"S1", p.stageS1}, {"S2", p.stageS2}, {"S3", p.stageS3}, {"S4", p.stageS4}, {"S5", p.stageS5},
	}
	for _, s := range stages {
		if d := s.fn(ctx, c); d != nil {
			d.Stage = s.name
			return p.persist(ctx, c, d)
		}
	}
	return p.persist(ctx, c, nil)
}

// loadRun resolves run_id (S0 tail). An unknown run cannot be audited (the chain is keyed by a
// runs row), so it is the one denial without an audit row.
func (p *Pipeline) loadRun(ctx context.Context, c *Call) *Deny {
	if c.Req.RunID == "" || c.Req.Tool == "" {
		return deny(CodeArgsInvalid, errors.New("run_id and tool are required"))
	}
	err := p.DB.Pool.QueryRow(ctx, `SELECT agent_id, user_id, status::text, policy_bundle_sha FROM runs WHERE id = $1`,
		c.Req.RunID).Scan(&c.Run.Agent, &c.Run.User, &c.Run.Status, &c.Run.BundleSHA)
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
