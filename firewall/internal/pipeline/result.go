package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/codes"
	"github.com/senaa07/warden/firewall/internal/values"
)

// ResultError is a refused result post; HTTP maps Status.
type ResultError struct {
	Status int
	Code   string
	Msg    string
}

func (e *ResultError) Error() string { return e.Code }

func resErr(status int, code, msg string) *ResultError { return &ResultError{status, code, msg} }

// ResultOutcome is the response of POST /v1/toolcalls/{id}/result. Content is never echoed.
type ResultOutcome struct {
	Status        string `json:"status"` // succeeded | failed
	ToolCallID    string `json:"tool_call_id"`
	OutputValueID string `json:"output_value_id"`
	Code          string `json:"code,omitempty"`
}

// toolReason is the reason of an error the tool itself reported (codes.FromTool), from its untrusted
// text. A read error counts as a tool that changes something.
func (x *ToolExecutor) toolReason(ctx context.Context, toolCallID, tool, text string) string {
	changes := true
	if err := x.DB.Pool.QueryRow(context.WithoutCancel(ctx), `SELECT `+changesSQL+` FROM tool_calls tc WHERE tc.id = $1`, toolCallID).Scan(&changes); err != nil {
		changes = true
		x.logger().Error("tool error: read the tool record", "tool_call", toolCallID, "err", err)
	}
	return reasonFromTool(tool, changes, text)
}

// reasonFromTool drops the prefix FastMCP puts before a tool's own error text.
func reasonFromTool(tool string, changes bool, text string) string {
	_, name, _ := strings.Cut(tool, ".")
	return codes.FromTool(tool, changes, strings.TrimPrefix(text, "Error executing tool "+name+": "))
}

type extCall struct {
	runID, user, tool, toolCallID string
	bundle                        []byte
	parents                       []string
}

// loadExternal loads a call awaiting a posted result and runs the checks every result post shares:
// capability, run and call status, executor=external. parents are the call's argument refs.
func (x *ToolExecutor) loadExternal(ctx context.Context, toolCallID, token string) (extCall, error) {
	var runID, agent, user, runStatus, executor, status, tool string
	var refs, bundle []byte
	err := x.DB.Pool.QueryRow(ctx, `
		SELECT tc.run_id, r.agent_id, r.user_id, r.status::text, r.policy_bundle_sha, tc.executor, tc.status, td.tool_name, tc.args_refs
		FROM tool_calls tc JOIN runs r ON r.id = tc.run_id
		JOIN tool_definitions td ON td.id = tc.tool_definition_id
		WHERE tc.id = $1`, toolCallID).
		Scan(&runID, &agent, &user, &runStatus, &bundle, &executor, &status, &tool, &refs)
	if errors.Is(err, pgx.ErrNoRows) {
		return extCall{}, resErr(404, "NOT_FOUND", "tool call not found")
	}
	if err != nil {
		return extCall{}, fmt.Errorf("load tool call: %w", err)
	}
	claims, err := x.Caps.Check(ctx, token, runID)
	if err != nil {
		code := capability.CodeOf(err)
		if code == "" {
			code = CodeCapabilityInvalid
		}
		return extCall{}, resErr(403, code, "capability does not authorise this call")
	}
	if claims.AgentID != agent || claims.UserID != user {
		return extCall{}, resErr(403, CodeCapabilityInvalid, "capability does not authorise this call")
	}
	if executor != "external" {
		return extCall{}, resErr(409, "NOT_EXTERNAL", "only executor=external calls take a posted result")
	}
	if runStatus != "running" && runStatus != "waiting_approval" {
		return extCall{}, resErr(409, CodeRunHalted, "run is not active")
	}
	if status != "decided" {
		return extCall{}, resErr(409, "CONFLICT", "call is not awaiting a result")
	}
	c := extCall{runID: runID, user: user, tool: tool, toolCallID: toolCallID, bundle: bundle}
	var m map[string]struct {
		Ref string `json:"ref"`
	}
	if err := json.Unmarshal(refs, &m); err != nil {
		return extCall{}, fmt.Errorf("args_refs: %w", err)
	}
	for name, a := range m {
		switch {
		case a.Ref == "":
		case values.ValidID(a.Ref):
			c.parents = append(c.parents, a.Ref)
		default:
			// Dropping a parent would loosen the lineage join; refs were validated at S3.
			return extCall{}, fmt.Errorf("args_refs %q holds an invalid ref", name)
		}
	}
	return c, nil
}

// Result is S10 for an executor=external call: the caller ran the tool and posts what it got.
// The call must be allowed (status decided), external, and not yet have a result; the same
// capability that made the call authorises the post. The row lock makes a second post lose.
func (x *ToolExecutor) Result(ctx context.Context, toolCallID, token, content string, isError bool) (ResultOutcome, error) {
	c, err := x.loadExternal(ctx, toolCallID, token)
	if err != nil {
		return ResultOutcome{}, err
	}
	runID, user, tool, bundle, parents := c.runID, c.user, c.tool, c.bundle, c.parents
	// rag.search results are labelled from the chunks, never from the caller: only an error text
	// (untrusted) may be posted as plain content.
	if tool == RagSearchTool && !isError {
		return ResultOutcome{}, resErr(400, "CHUNKS_REQUIRED", "rag.search results are posted as chunk_ids")
	}
	label, err := x.outputLabel(tool, user, isError)
	if err != nil {
		return ResultOutcome{}, fmt.Errorf("output label: %w", err)
	}
	final, errCode := "succeeded", ""
	if isError {
		final, errCode = "failed", x.toolReason(ctx, toolCallID, tool, content)
	}
	var id string
	err = x.DB.Tx(ctx, func(tx pgx.Tx) error {
		var cur string
		if err := tx.QueryRow(ctx, `SELECT status FROM tool_calls WHERE id=$1 FOR UPDATE`, toolCallID).Scan(&cur); err != nil {
			return err
		}
		if cur != "decided" {
			return resErr(409, "CONFLICT", "call already has a result")
		}
		var err error
		oc := outCtx{RunID: runID, ToolCallID: toolCallID, Tool: tool, User: user, BundleSHA: bundle}
		id, err = x.putOutput(ctx, tx, oc, label, "text", []byte(content), parents, true)
		if err != nil {
			return err
		}
		var ec *string
		if errCode != "" {
			ec = &errCode
		}
		_, err = tx.Exec(ctx, `UPDATE tool_calls SET status=$2, error_code=$3, output_value_id=$4, finished_at=now() WHERE id=$1`,
			toolCallID, final, ec, id)
		return err
	})
	var re *ResultError
	switch {
	case errors.As(err, &re):
		return ResultOutcome{}, re
	case err != nil:
		return ResultOutcome{}, fmt.Errorf("store result: %w", err)
	}
	x.Metrics.ToolCall(tool, final)
	return ResultOutcome{Status: final, ToolCallID: toolCallID, OutputValueID: id, Code: errCode}, nil
}
