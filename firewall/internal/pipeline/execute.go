package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/mcpclient"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/store"
	"github.com/senaa07/warden/firewall/internal/telemetry"
	"github.com/senaa07/warden/firewall/internal/values"
)

// ToolCaller is the part of an MCP session execution needs.
type ToolCaller interface {
	CallTool(ctx context.Context, name string, args, meta map[string]any) (*mcpclient.CallResult, error)
}

// CredentialMinter mints the per-call tool credential (broker.Broker).
type CredentialMinter interface {
	Mint(user, server string) (string, error)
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
	l := values.Label{Integrity: o.Integrity, Confidentiality: o.Confidentiality}
	if forceUntrusted {
		l.Integrity = values.Untrusted
	}
	for _, r := range o.Readers {
		if r == "$user" {
			r = user
		}
		if !slices.Contains(l.Readers, r) {
			l.Readers = append(l.Readers, r)
		}
	}
	if err := l.Valid(); err != nil {
		return values.Label{}, err
	}
	return l, nil
}

// failed finalises a call as failed. It runs on a context that survives the caller's cancellation,
// so a client disconnect cannot leave a half-recorded call.
func (x *ToolExecutor) failed(ctx context.Context, c *Call, code string, cause error) Outcome {
	ctx = context.WithoutCancel(ctx)
	if cause != nil {
		x.logger().Error("tool execution failed", "run", c.Req.RunID, "tool", c.Req.Tool, "tool_call", c.ToolCallID, "code", code, "err", cause)
	}
	if _, err := x.DB.Pool.Exec(ctx, `UPDATE tool_calls SET status='failed', error_code=$2, finished_at=now() WHERE id=$1`, c.ToolCallID, code); err != nil {
		x.logger().Error("tool_calls update after failure", "tool_call", c.ToolCallID, "err", err)
	}
	x.Metrics.ToolCall(c.Req.Tool, "failed")
	return Outcome{Status: StatusFailed, Code: code, SafeMessage: SafeMessage(code), ToolCallID: c.ToolCallID, DecisionID: 0}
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
	if out.Status == StatusFailed {
		span.SetStatus(codes.Error, out.Code)
	}
	return out, nil
}

func (x *ToolExecutor) execute(ctx context.Context, c *Call, server, name string) Outcome {
	// Everything that can fail without side effects happens before the tool is called.
	label, err := x.outputLabel(c.Req.Tool, c.Run.User, false)
	if err != nil {
		return x.failed(ctx, c, CodeExecutionFailed, err)
	}
	var email string
	if err := x.DB.Pool.QueryRow(ctx, `SELECT COALESCE(attributes->>'email','') FROM principals WHERE id = $1`, c.Run.User).Scan(&email); err != nil || email == "" {
		return x.failed(ctx, c, CodeExecutionFailed, fmt.Errorf("mailbox of %s: %v", c.Run.User, errors.Join(err, errors.New("empty email"))))
	}
	cred, err := x.Broker.Mint(email, server)
	if err != nil {
		return x.failed(ctx, c, CodeExecutionFailed, err)
	}
	limit, err := x.timeout(ctx)
	if err != nil {
		return x.failed(ctx, c, CodeExecutionFailed, err)
	}
	sess, err := x.Callers(ctx, c.Req.RunID, server)
	if err != nil || sess == nil {
		return x.failed(ctx, c, CodeExecutionFailed, fmt.Errorf("session: %w", errors.Join(err, errors.New("no session"))))
	}
	args := resolveArgs(c)

	tag, err := x.DB.Pool.Exec(ctx, `UPDATE tool_calls SET status='executing' WHERE id=$1 AND status='decided'`, c.ToolCallID)
	if err != nil || tag.RowsAffected() != 1 {
		return x.failed(ctx, c, CodeExecutionFailed, fmt.Errorf("mark executing: %w", errors.Join(err, errors.New("call is not in status decided"))))
	}

	callCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	// Only the broker credential travels with the call; the capability token is not in scope here.
	res, err := sess.CallTool(callCtx, name, args, map[string]any{"warden_credential": cred})
	switch {
	case err != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil:
		return x.failed(ctx, c, CodeSandboxTimeout, err)
	case err != nil:
		return x.failed(ctx, c, CodeExecutionFailed, err)
	}

	parents := parentsOf(c)
	if res.IsError {
		text := res.Text
		if text == "" {
			text = "tool reported an error"
		}
		el, lerr := x.outputLabel(c.Req.Tool, c.Run.User, true)
		if lerr != nil {
			return x.failed(ctx, c, CodeToolError, lerr)
		}
		id, serr := x.finish(ctx, c, "failed", CodeToolError, el, "text", []byte(text), parents)
		if serr != nil {
			return x.failed(ctx, c, CodeToolError, serr)
		}
		return Outcome{Status: StatusFailed, Code: CodeToolError, SafeMessage: SafeMessage(CodeToolError), ToolCallID: c.ToolCallID, OutputValueID: id}
	}
	content, vtype, cerr := contentOf(res)
	if cerr != nil {
		return x.failed(ctx, c, CodeExecutionFailed, cerr)
	}
	id, serr := x.finish(ctx, c, "succeeded", "", label, vtype, content, parents)
	if serr != nil {
		return x.failed(ctx, c, CodeExecutionFailed, fmt.Errorf("store output: %w", serr))
	}
	return Outcome{Status: StatusAllowed, ToolCallID: c.ToolCallID, OutputValueID: id}
}

// contentOf picks the stored content of a tool result: the text blocks, else the structured result.
func contentOf(res *mcpclient.CallResult) ([]byte, string, error) {
	if res.Text != "" || res.Structured == nil {
		return []byte(res.Text), "text", nil
	}
	b, err := json.Marshal(res.Structured)
	if err != nil {
		return nil, "", fmt.Errorf("structured result: %w", err)
	}
	return b, "json", nil
}

// finish is S10 for one call: it stores the output value (lineage parents = the call's argument
// values) and finalises the tool_calls row in one transaction. Field-level labels, forbidden
// fields and tags (Task 8) hook in here: process content into the stored form before Put.
func (x *ToolExecutor) finish(ctx context.Context, c *Call, status, errCode string, l values.Label, vtype string, content []byte, parents []string) (string, error) {
	ctx = context.WithoutCancel(ctx)
	var id string
	err := x.DB.Tx(ctx, func(tx pgx.Tx) error {
		var err error
		id, err = x.Values.Put(ctx, tx, values.NewValue{
			RunID: c.Req.RunID, ProducerKind: "tool_output", ProducerRef: c.Req.Tool + "#" + c.ToolCallID,
			Label: l, ValueType: vtype, Content: content, Parents: parents,
		})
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
		if a.Literal {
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
