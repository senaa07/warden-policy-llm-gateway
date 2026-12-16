package pipeline

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/senaa07/warden/firewall/internal/sandboxclient"
	"github.com/senaa07/warden/firewall/internal/values"
)

// CodeRunner runs code in a per-call sandbox (sandboxclient.Client).
type CodeRunner interface {
	Exec(ctx context.Context, runID, callID, code string, inputs []sandboxclient.ExecInput) (*sandboxclient.ExecResult, error)
}

// pyexecLimit bounds the manager call: the manager's own wall clock is 60 s, this only keeps a
// stuck manager from holding the call forever.
const pyexecLimit = 90 * time.Second

// maxPyexecInputs matches the tool's input schema (maxItems).
const maxPyexecInputs = 8

// pyexecInput is one input value read for the sandbox.
type pyexecInput struct {
	ID      string
	Label   values.Label
	Content []byte
}

// inputRefs lists the value ids of the `inputs` argument (already validated by the pinned schema).
func inputRefs(c *Call) ([]string, error) {
	a, ok := c.Args["inputs"]
	if !ok {
		return nil, nil
	}
	list, ok := a.JSON.([]any)
	if !ok {
		return nil, errors.New("inputs is not an array")
	}
	var ids []string
	for _, e := range list {
		m, ok := e.(map[string]any)
		id, _ := m["ref"].(string)
		if !ok || !values.ValidID(id) {
			return nil, errors.New("inputs entry is not {ref: value id}")
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) > maxPyexecInputs {
		return nil, errors.New("too many inputs")
	}
	return ids, nil
}

// readInputs reads each input value's plaintext. This is a firewall-internal read (no LLM sees it,
// so no LLM confidentiality cap applies); like every tool input, a value must belong to the run.
func (x *ToolExecutor) readInputs(ctx context.Context, runID string, ids []string) ([]pyexecInput, string, error) {
	out := make([]pyexecInput, 0, len(ids))
	for _, id := range ids {
		meta, err := x.Values.Meta(ctx, id)
		switch {
		case errors.Is(err, values.ErrNotFound):
			return nil, CodeValueNotFound, err
		case err != nil:
			return nil, CodeValueUnavailable, err
		case meta.RunID != runID:
			return nil, CodeValueNotFound, errors.New("input belongs to another run") // as indistinguishable as for any ref
		}
		content, err := x.Values.Content(ctx, id)
		switch {
		case errors.Is(err, values.ErrExpired):
			return nil, CodeValueExpired, err
		case errors.Is(err, values.ErrNotFound):
			return nil, CodeValueNotFound, err
		case err != nil:
			return nil, CodeValueUnavailable, err
		}
		l, err := x.Values.Effective(ctx, id)
		if err != nil {
			return nil, CodeLabelFailed, err
		}
		out = append(out, pyexecInput{ID: id, Label: l, Content: content})
	}
	return out, "", nil
}

// executePyexec runs an allowed pyexec.run call: it reads the input values, streams them through
// the manager into a throwaway sandbox and stores stdout, stderr and every file as values labelled
// with the join of the inputs' labels and the label of the code. Nothing is ever sent to an LLM,
// and the manager never sees a label or a value id's meaning (the names are opaque to it).
func (x *ToolExecutor) executePyexec(ctx context.Context, c *Call) Outcome {
	if x.Code == nil {
		return x.failed(ctx, c, CodeSandboxUnavailable, errors.New("no code runner configured"))
	}
	floor, err := x.outputLabel(c.Req.Tool, c.Run.User, false)
	if err != nil {
		return x.failed(ctx, c, CodeExecutionFailed, err)
	}
	var codeArg any
	if a := c.Args["code"]; a != nil {
		codeArg = a.JSON // the decoded literal (or the value's content)
	}
	if r, ok := c.Redacted["code"]; ok {
		codeArg = r // tag redaction rewrote it
	}
	code, _ := codeArg.(string)
	if code == "" {
		return x.failed(ctx, c, CodeExecutionFailed, errors.New("code is not a string"))
	}
	ids, err := inputRefs(c)
	if err != nil {
		return x.failed(ctx, c, CodeExecutionFailed, err)
	}
	ins, code2, err := x.readInputs(ctx, c.Req.RunID, ids)
	if err != nil {
		return x.failed(ctx, c, code2, err)
	}
	// The output label: join of the floor (the annotation, an identity), every input's effective
	// label and the label of the code (a classified planner literal, or a value's label).
	labels := []values.Label{floor}
	if a := c.Args["code"]; a != nil {
		labels = append(labels, a.Label)
	}
	req := make([]sandboxclient.ExecInput, 0, len(ins))
	for _, in := range ins {
		labels = append(labels, in.Label)
		req = append(req, sandboxclient.ExecInput{Name: in.ID, B64: base64.StdEncoding.EncodeToString(in.Content)})
	}
	label := values.Join(labels...)
	label.Endorsed = false // a derived value is never endorsed

	if out := x.capCheck(ctx, c); out != nil {
		return *out
	}
	if out := x.markExecuting(ctx, c); out != nil {
		return *out
	}
	// Detached from the client's request, like every call after the allow commits.
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pyexecLimit)
	defer cancel()
	res, err := x.Code.Exec(callCtx, c.Req.RunID, c.ToolCallID, code, req)
	switch {
	case err != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded):
		return x.failed(ctx, c, CodeSandboxTimeout, err)
	case errors.Is(err, sandboxclient.ErrUnavailable):
		return x.failed(ctx, c, CodeSandboxUnavailable, err)
	case err != nil:
		return x.failed(ctx, c, CodeExecutionFailed, err)
	case res.KilledReason == "timeout":
		return x.failed(ctx, c, CodeSandboxTimeout, errors.New("code exceeded the wall clock"))
	}
	status, errCode := "succeeded", ""
	if res.KilledReason != "" {
		status, errCode = "failed", CodeToolError // oom or pids: the outputs so far are still returned
	}
	id, err := x.storePyexec(ctx, c, label, ids, res, status, errCode)
	if err != nil {
		return x.failed(ctx, c, CodeExecutionFailed, fmt.Errorf("store output: %w", err))
	}
	if status == "failed" {
		return Outcome{Status: StatusFailed, Code: errCode, SafeMessage: SafeMessage(errCode), ToolCallID: c.ToolCallID, OutputValueID: id}
	}
	return Outcome{Status: StatusAllowed, ToolCallID: c.ToolCallID, OutputValueID: id}
}

// fileValueType picks the value type of a file the code wrote.
func fileValueType(name string, b []byte) string {
	switch {
	case !utf8.Valid(b) || slices.Contains(b, 0):
		return "file"
	case strings.HasSuffix(strings.ToLower(name), ".json") && json.Valid(b):
		return "json"
	}
	return "text"
}

// storePyexec stores stdout, stderr and the files as values and a JSON manifest naming them (the
// call's output value). All carry label and have the inputs (and a code ref) as lineage parents.
func (x *ToolExecutor) storePyexec(ctx context.Context, c *Call, label values.Label, inputIDs []string, res *sandboxclient.ExecResult, status, errCode string) (string, error) {
	ctx = context.WithoutCancel(ctx)
	parents := slices.Clone(inputIDs)
	if a := c.Args["code"]; a != nil && a.ValueID != "" {
		parents = append(parents, a.ValueID)
	}
	dec := func(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
	var manifestID string
	err := x.DB.Tx(ctx, func(tx pgx.Tx) error {
		put := func(ref, vt string, content []byte) (string, error) {
			return x.Values.Put(ctx, tx, values.NewValue{RunID: c.Req.RunID, ProducerKind: "tool_output",
				ProducerRef: c.Req.Tool + "#" + c.ToolCallID + ":" + ref, Label: label, ValueType: vt, Content: content, Parents: parents})
		}
		stream := func(ref, b64 string) (string, error) {
			b, err := dec(b64)
			if err != nil {
				return "", fmt.Errorf("%s is not base64", ref)
			}
			return put(ref, "text", []byte(strings.ToValidUTF8(string(b), "�")))
		}
		so, err := stream("stdout", res.StdoutB64)
		if err != nil {
			return err
		}
		se, err := stream("stderr", res.StderrB64)
		if err != nil {
			return err
		}
		type fileRef struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		files := make([]fileRef, 0, len(res.Files))
		for _, f := range res.Files {
			b, err := dec(f.B64)
			if err != nil {
				return fmt.Errorf("file %q is not base64", f.Name)
			}
			fid, err := put("file:"+f.Name, fileValueType(f.Name, b), b)
			if err != nil {
				return err
			}
			files = append(files, fileRef{f.Name, fid})
		}
		manifest, err := json.Marshal(map[string]any{
			"exit_code": res.ExitCode, "stdout": so, "stderr": se, "files": files,
			"truncated": res.Truncated, "killed_reason": res.KilledReason,
		})
		if err != nil {
			return err
		}
		if manifestID, err = put("manifest", "json", manifest); err != nil {
			return err
		}
		var ec *string
		if errCode != "" {
			ec = &errCode
		}
		tag, err := tx.Exec(ctx, `UPDATE tool_calls SET status=$2, error_code=$3, output_value_id=$4, finished_at=now()
			WHERE id=$1 AND status IN ('executing','decided')`, c.ToolCallID, status, ec, manifestID)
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
	return manifestID, nil
}
