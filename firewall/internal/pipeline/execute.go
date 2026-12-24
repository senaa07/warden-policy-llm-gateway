package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/senaa07/warden/firewall/internal/audit"
	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/governance"
	"github.com/senaa07/warden/firewall/internal/mcpclient"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/sandboxclient"
	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/telemetry"
	"github.com/senaa07/warden/firewall/internal/values"
)

// ToolCaller is the part of an MCP session execution needs.
type ToolCaller interface {
	CallTool(ctx context.Context, name string, args, meta map[string]any) (*mcpclient.CallResult, error)
}

// CredentialMinter mints the per-call tool credential (broker.Broker); scope is the exact tool
// (<server>.<mcp_tool>), call the tool call id.
type CredentialMinter interface {
	Mint(user, scope, call string) (string, error)
}

// ToolProfile is the sandbox profile whose timeout bounds tool execution (unsandboxed compose
// containers in M2; M4 moves tool servers into per-profile sandboxes).
const ToolProfile = "tool-default"

// ToolExecutor is S9 (lite) and S10: it runs an allowed call over MCP with a broker credential
// and stores the output as a labelled value. It implements Executor and also accepts the result
// of an external call.
type ToolExecutor struct {
	DB     *store.DB
	Values *values.Store
	Caps   *capability.Service
	Broker CredentialMinter
	// Callers returns the run's MCP session for a server.
	Callers func(ctx context.Context, runID, server string) (ToolCaller, error)
	// Output returns the tool's source annotation label (registry tool name "<server>.<tool>").
	Output func(tool string) (registry.OutputLabel, bool)
	// Timeout returns the tool timeout; nil reads sandbox_profiles.timeout_ms of ToolProfile.
	Timeout func(ctx context.Context) (time.Duration, error)
	// Code runs pyexec calls (nil: they fail SANDBOX_UNAVAILABLE).
	Code    CodeRunner
	Metrics *telemetry.Metrics
	Tracer  trace.Tracer
	Log     *slog.Logger
}

func (x *ToolExecutor) logger() *slog.Logger {
	if x.Log != nil {
		return x.Log
	}
	return slog.Default()
}

func (x *ToolExecutor) tracer() trace.Tracer {
	if x.Tracer != nil {
		return x.Tracer
	}
	return otel.Tracer("github.com/senaa07/warden/firewall")
}

func (x *ToolExecutor) timeout(ctx context.Context) (time.Duration, error) {
	if x.Timeout != nil {
		return x.Timeout(ctx)
	}
	var ms int
	if err := x.DB.Pool.QueryRow(ctx, `SELECT timeout_ms FROM sandbox_profiles WHERE id = $1`, ToolProfile).Scan(&ms); err != nil {
		return 0, fmt.Errorf("sandbox profile %s: %w", ToolProfile, err)
	}
	if ms <= 0 {
		return 0, fmt.Errorf("sandbox profile %s: timeout_ms %d", ToolProfile, ms)
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// outputLabel builds the label of a tool's output from its source annotation: "$user" becomes the
// run's user. The result joins with the run context through the lineage parents (spec 7.1), which
// the store applies when it computes the effective label. forceUntrusted is for error text.
func (x *ToolExecutor) outputLabel(tool, user string, forceUntrusted bool) (values.Label, error) {
	o, ok := x.Output(tool)
	if !ok {
		return values.Label{}, fmt.Errorf("no source annotation for %s", tool)
	}
	return labelFrom(o, user, forceUntrusted)
}

// toolErr marks an error whose text came from a tool server (untrusted: it may echo argument
// content), so it is logged at debug level only.
type toolErr struct{ error }

func (e toolErr) Unwrap() error { return e.error }

// failed finalises a call as failed. It runs on a context that survives the caller's cancellation,
// so a client disconnect cannot leave a half-recorded call.
func (x *ToolExecutor) failed(ctx context.Context, c *Call, code string, cause error) Outcome {
	ctx = context.WithoutCancel(ctx)
	if cause != nil {
		attrs := []any{"run", c.Req.RunID, "tool", c.Req.Tool, "tool_call", c.ToolCallID, "code", code}
		var te toolErr
		if errors.As(cause, &te) {
			x.logger().Error("tool execution failed", attrs...)
			// A governed tool's error text may echo a forbidden field: it is never logged, at any level.
			if !x.hasFields(c.Req.Tool) {
				x.logger().Debug("tool execution failed detail", append(attrs, "err", cause)...)
			}
		} else {
			x.logger().Error("tool execution failed", append(attrs, "err", cause)...)
		}
	}
	err := x.DB.Tx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE tool_calls SET status='failed', error_code=$2, finished_at=now()
			WHERE id=$1 AND status IN ('decided','executing')`, c.ToolCallID, code)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("tool call is not open")
		}
		if code != CodeOutputShapeMismatch {
			return nil
		}
		// A governance fail-closed: leave a row in the chain (the tool name only, never content).
		red, err := json.Marshal(map[string]any{"tool": c.Req.Tool})
		if err != nil {
			return err
		}
		sum := sha256.Sum256(red)
		_, err = audit.Append(ctx, tx, audit.Decision{
			RunID: c.Req.RunID, ToolCallID: c.ToolCallID, Stage: "S10", Effect: "deny", Reasons: []string{code},
			BundleSHA: c.Run.BundleSHA, InputSHA256: sum[:], InputRedacted: red,
		})
		return err
	})
	if err != nil {
		x.logger().Error("tool_calls update after failure", "tool_call", c.ToolCallID, "err", err)
		if code == CodeOutputShapeMismatch {
			// The audit row could not be written, so the status update rolled back with it. Never leave
			// the call executing: close it on its own as RESULT_NOT_SAVED (the tool ran; its output is never stored).
			code = CodeResultNotSaved
			if _, uerr := x.DB.Pool.Exec(ctx, `UPDATE tool_calls SET status='failed', error_code=$2, finished_at=now()
				WHERE id=$1 AND status IN ('decided','executing')`, c.ToolCallID, code); uerr != nil {
				x.logger().Error("tool_calls fallback update", "tool_call", c.ToolCallID, "err", uerr)
			}
		}
	}
	x.Metrics.ToolCall(c.Req.Tool, "failed")
	return Outcome{Status: StatusFailed, Code: code, SafeMessage: SafeMessage(code), ToolCallID: c.ToolCallID}
}

// Execute runs one allowed call. It never retries: any failure after the allow is recorded in
// tool_calls (status failed + error_code) and returned as status=failed.
func (x *ToolExecutor) Execute(ctx context.Context, c *Call, decisionID int64) (Outcome, error) {
	server, name, _ := strings.Cut(c.Req.Tool, ".")
	ctx, span := x.tracer().Start(ctx, "tool.execute", trace.WithAttributes(
		attribute.String("warden.tool", c.Req.Tool), attribute.String("warden.run_id", c.Req.RunID),
		attribute.String("warden.tool_call_id", c.ToolCallID)))
	defer span.End()
	out := x.execute(ctx, c, server, name)
	out.DecisionID = decisionID
	span.SetAttributes(attribute.String("warden.status", out.Status), attribute.String("warden.code", out.Code))
	if c.Authenticated {
		span.SetAttributes(telemetry.RunAttrs(c.Run.User, c.Req.RunID)...)
	}
	span.SetAttributes(telemetry.Meta("tool", toolOf(c)), telemetry.Meta("decision", out.Status),
		telemetry.Meta("code", out.Code), telemetry.Meta("stage", "S9"))
	if c.OutputLabel != nil {
		span.SetAttributes(telemetry.Output(`{"output":` + labelSummary(*c.OutputLabel) + `}`))
	}
	if out.Status == StatusFailed {
		span.SetStatus(codes.Error, out.Code)
		telemetry.Flag(span, "ERROR", out.Code+": "+out.SafeMessage)
	}
	return out, nil
}

func (x *ToolExecutor) execute(ctx context.Context, c *Call, server, name string) Outcome {
	if c.Executor == "pyexec" {
		return x.executePyexec(ctx, c)
	}
	// Everything that can fail without side effects happens before the tool is called.
	label, err := x.outputLabel(c.Req.Tool, c.Run.User, false)
	if err != nil {
		return x.failed(ctx, c, CodeNotStarted, err)
	}
	c.OutputLabel = &label
	var email string
	if err := x.DB.Pool.QueryRow(ctx, `SELECT COALESCE(attributes->>'email','') FROM principals WHERE id = $1`, c.Run.User).Scan(&email); err != nil || email == "" {
		return x.failed(ctx, c, CodeNotStarted, fmt.Errorf("mailbox of %s: %w", c.Run.User, errors.Join(err, errors.New("empty email"))))
	}
	limit, err := x.timeout(ctx)
	if err != nil {
		return x.failed(ctx, c, CodeNotStarted, err)
	}
	sess, err := x.Callers(ctx, c.Req.RunID, server)
	if errors.Is(err, sandboxclient.ErrUnavailable) {
		return x.failed(ctx, c, CodeSandboxUnavailable, err)
	}
	if err != nil || sess == nil {
		return x.failed(ctx, c, CodeNotStarted, fmt.Errorf("session: %w", errors.Join(err, errors.New("no session"))))
	}
	args := resolveArgs(c)

	if out := x.capCheck(ctx, c); out != nil {
		return *out
	}
	// The credential is minted last so session setup does not eat into its 60 s.
	cred, err := x.Broker.Mint(email, c.Req.Tool, c.ToolCallID)
	if err != nil {
		return x.failed(ctx, c, CodeNotStarted, err)
	}
	if out := x.markExecuting(ctx, c); out != nil {
		return *out
	}

	// The call runs on a context detached from the client's request: once the allow is committed
	// and the call starts, only the timeout ends it. A timed-out call may still have had its side
	// effect on the tool server; SANDBOX_TIMEOUT means "outcome unknown", never "did not run".
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	defer cancel()
	// Only the broker credential travels with the call; the capability token is not in scope here.
	res, err := sess.CallTool(callCtx, name, args, map[string]any{"warden_credential": cred})
	switch {
	case err != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded):
		return x.failed(ctx, c, CodeSandboxTimeout, toolErr{err})
	case err != nil:
		// Every error counts as a lost reply: the SDK reports a refused connection, a reset after the
		// request was written and an unreadable answer alike.
		return x.failed(ctx, c, CodeToolReplyLost, toolErr{err})
	}

	parents := parentsOf(c)
	if res.IsError {
		text := res.Text
		if text == "" {
			text = "tool reported an error"
		}
		code := x.toolReason(ctx, c.ToolCallID, c.Req.Tool, text)
		el, lerr := x.outputLabel(c.Req.Tool, c.Run.User, true)
		if lerr != nil {
			return x.failed(ctx, c, code, lerr)
		}
		id, serr := x.finish(ctx, c, "failed", code, el, "text", []byte(text), parents)
		if serr != nil {
			return x.failed(ctx, c, code, serr)
		}
		return Outcome{Status: StatusFailed, Code: code, SafeMessage: SafeMessage(code), ToolCallID: c.ToolCallID, OutputValueID: id}
	}
	if res.Text == "" && res.Structured == nil && res.NonText > 0 {
		return x.failed(ctx, c, CodeResultNotSaved, errors.New("result has only non-text content, which is not carried"))
	}
	content, vtype, cerr := contentOf(res, x.hasFields(c.Req.Tool))
	if errors.Is(cerr, errShapeMismatch) {
		return x.failed(ctx, c, CodeOutputShapeMismatch, cerr)
	}
	if cerr != nil {
		return x.failed(ctx, c, CodeResultNotSaved, cerr)
	}
	id, serr := x.finish(ctx, c, "succeeded", "", label, vtype, content, parents)
	if serr != nil {
		return x.failed(ctx, c, CodeResultNotSaved, fmt.Errorf("store output: %w", serr))
	}
	return Outcome{Status: StatusAllowed, ToolCallID: c.ToolCallID, OutputValueID: id}
}

// hasFields reports whether the tool's output annotation declares field labels.
func (x *ToolExecutor) hasFields(tool string) bool {
	o, ok := x.Output(tool)
	return ok && len(o.Fields) > 0
}

// contentOf picks the stored content of a tool result: the text blocks, else the structured result.
// A tool with field labels is read from its structured result when it has one, so the field paths
// apply to the same document the tool returned.
func contentOf(res *mcpclient.CallResult, fields bool) ([]byte, string, error) {
	if (res.Text != "" || res.Structured == nil) && (!fields || res.Structured == nil) {
		return []byte(res.Text), "text", nil
	}
	if fields {
		// FastMCP wraps a tool that returns a JSON string as {"result": "<json text>"}: the field
		// paths apply to the document inside the string, never to the wrapper.
		if m, ok := res.Structured.(map[string]any); ok && len(m) == 1 {
			if s, isStr := m["result"].(string); isStr {
				doc, err := parseWrapped(s)
				if err != nil {
					return nil, "", err
				}
				return doc, "json", nil
			}
		}
	}
	b, err := json.Marshal(res.Structured)
	if err != nil {
		return nil, "", fmt.Errorf("structured result: %w", err)
	}
	return b, "json", nil
}

// errShapeMismatch: a field-labelled tool returned a wrapped string that is not a JSON object or
// an array of objects. The raw text is never stored (it could carry a forbidden field).
var errShapeMismatch = errors.New("wrapped output is not a JSON object or array of objects")

// parseWrapped parses the string inside a {"result": ...} wrapper into a JSON object or array of
// objects, re-encoded without HTML escaping. Anything else fails closed.
func parseWrapped(s string) ([]byte, error) {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errShapeMismatch
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errShapeMismatch
	}
	switch t := v.(type) {
	case map[string]any:
	case []any:
		for _, e := range t {
			if _, ok := e.(map[string]any); !ok {
				return nil, errShapeMismatch
			}
		}
	default:
		return nil, errShapeMismatch
	}
	return governance.Marshal(v)
}

// finish is S10 for one call: it stores the output value (lineage parents = the call's argument
// values) and finalises the tool_calls row in one transaction. Field-level labels, forbidden
// fields and tags are applied by putOutput (successful outputs only).
func (x *ToolExecutor) finish(ctx context.Context, c *Call, status, errCode string, l values.Label, vtype string, content []byte, parents []string) (string, error) {
	ctx = context.WithoutCancel(ctx)
	var id string
	err := x.DB.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		oc := outCtx{RunID: c.Req.RunID, ToolCallID: c.ToolCallID, Tool: c.Req.Tool, User: c.Run.User, BundleSHA: c.Run.BundleSHA}
		id, err = x.putOutput(ctx, tx, oc, l, vtype, content, parents, true)
		if err != nil {
			return err
		}
		var ec *string
		if errCode != "" {
			ec = &errCode
		}
		tag, err := tx.Exec(ctx, `UPDATE tool_calls SET status=$2, error_code=$3, output_value_id=$4, finished_at=now()
			WHERE id=$1 AND status IN ('executing','decided')`, c.ToolCallID, status, ec, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("tool call is not open")
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	x.Metrics.ToolCall(c.Req.Tool, status)
	return id, nil
}

// resolveArgs builds the tool arguments from the top-level arguments S3 resolved: a ref becomes
// its plaintext, a literal is passed through byte for byte. A {"ref"} object nested inside a
// literal is literal data and is never resolved.
func resolveArgs(c *Call) map[string]any {
	args := make(map[string]any, len(c.Args))
	for name, a := range c.Args {
		if r, ok := c.Redacted[name]; ok {
			args[name] = r // tag redaction rewrote this argument
		} else if a.Literal {
			args[name] = c.Req.Args[name].Literal
		} else {
			args[name] = a.JSON
		}
	}
	return args
}

func parentsOf(c *Call) []string {
	var ps []string
	for _, a := range c.Args {
		if a.ValueID != "" {
			ps = append(ps, a.ValueID)
		}
	}
	return ps
}

// capCheck re-checks right before the side effect (S7 committed a while ago): the capability must
// not be revoked (jti or agent kill switch; Redis down fails closed) and the run must still be live.
func (x *ToolExecutor) capCheck(ctx context.Context, c *Call) *Outcome {
	if _, err := x.Caps.Check(ctx, c.Token, c.Req.RunID); err != nil {
		code := capability.CodeOf(err)
		if code == "" {
			code = CodeCapabilityInvalid
		}
		out := x.failed(ctx, c, code, err)
		return &out
	}
	return nil
}

// markExecuting moves the call from decided to executing, or says why it cannot run.
func (x *ToolExecutor) markExecuting(ctx context.Context, c *Call) *Outcome {
	tag, err := x.DB.Pool.Exec(ctx, `UPDATE tool_calls tc SET status='executing', started_at=now() FROM runs r
		WHERE tc.id=$1 AND tc.status='decided' AND r.id = tc.run_id AND r.status IN ('running','waiting_approval')`, c.ToolCallID)
	if err != nil {
		out := x.failed(ctx, c, CodeNotStarted, fmt.Errorf("mark executing: %w", err))
		return &out
	}
	if tag.RowsAffected() != 1 {
		// Nothing is executed. Say why: the call is no longer decided (a sweep failed it, say), or
		// the run is not live.
		var callStatus string
		if err := x.DB.Pool.QueryRow(ctx, `SELECT status FROM tool_calls WHERE id=$1`, c.ToolCallID).Scan(&callStatus); err != nil || callStatus != "decided" {
			out := x.failed(ctx, c, CodeNotExecutable, fmt.Errorf("mark executing: call status %q: %w", callStatus, err))
			return &out
		}
		out := x.failed(ctx, c, CodeRunHalted, errors.New("mark executing: run not live"))
		return &out
	}
	return nil
}
