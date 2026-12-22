package pipeline

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/senaa07/warden/firewall/internal/approvals"
	"github.com/senaa07/warden/firewall/internal/capability"
	"github.com/senaa07/warden/firewall/internal/literals"
	"github.com/senaa07/warden/firewall/internal/policy"
	"github.com/senaa07/warden/firewall/internal/registry"
	"github.com/senaa07/warden/firewall/internal/values"
)

// Request is the body of POST /v1/toolcalls (design 6.1).
type Request struct {
	RunID    string             `json:"run_id"`
	Step     int                `json:"step"`
	Tool     string             `json:"tool"`
	Args     map[string]ArgSpec `json:"args"`
	Executor string             `json:"executor"`
	// ApprovalID resubmits the call with its approval (approved, unused, same run/tool/args).
	ApprovalID string `json:"approval_id,omitempty"`
}

// ArgSpec is one argument: exactly one of {"ref": "v_..."} or {"literal": ...}. Any other key
// (a smuggled "label", say) makes the call ARGS_INVALID.
type ArgSpec struct {
	Ref        string
	Literal    json.RawMessage
	HasLiteral bool
	Malformed  string // non-empty: why the spec is invalid
}

// UnmarshalJSON never fails: a malformed spec is recorded so S3 can deny it with an audit row.
func (a *ArgSpec) UnmarshalJSON(b []byte) error {
	*a = ArgSpec{}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		a.Malformed = "argument must be an object {ref} or {literal}"
		return nil
	}
	for k, v := range m {
		switch k {
		case "ref":
			if err := json.Unmarshal(v, &a.Ref); err != nil || a.Ref == "" {
				a.Malformed = "ref must be a non-empty string"
			}
		case "literal":
			a.Literal, a.HasLiteral = v, true
		default:
			a.Malformed = "unknown key " + k + " (labels cannot be supplied)"
		}
	}
	if a.Malformed == "" && (a.Ref != "") == a.HasLiteral {
		a.Malformed = "exactly one of ref or literal is required"
	}
	return nil
}

// Status values of a pipeline outcome.
const (
	StatusAllowed         = "allowed"
	StatusPendingApproval = "pending_approval"
	StatusBlocked         = "blocked"
	// StatusFailed: the call was allowed but its execution failed (never retried).
	StatusFailed = "failed"
)

// Outcome is the response body of POST /v1/toolcalls.
type Outcome struct {
	Status        string `json:"status"`
	ToolCallID    string `json:"tool_call_id,omitempty"`
	OutputValueID string `json:"output_value_id,omitempty"`
	ApprovalID    string `json:"approval_id,omitempty"`
	// Kind of a pending approval: user_confirm or approver.
	Kind        string `json:"kind,omitempty"`
	Code        string `json:"code,omitempty"`
	SafeMessage string `json:"safe_message,omitempty"`
	DecisionID  int64  `json:"decision_id,omitempty"`
}

type runRow struct {
	Agent, User, Status string
	Ended               bool // runs.ended_at is set: the run was ended, whatever its status
	BundleSHA           []byte
}

type sinkSpec struct {
	Param             string `json:"param"`
	Kind              string `json:"kind"`
	RequiresIntegrity string `json:"requires_integrity,omitempty"`
}

// argInfo is one resolved argument.
type argInfo struct {
	ValueID string
	Label   values.Label
	JSON    any      // value for schema validation
	Strings []string // string forms (recipients, url, scan)
	Literal bool     // planner literal
	// Classified, Source and Reason record how a literal's label was decided (never the text).
	Classified bool
	Source     string
	Reason     string
	// bundle and recipient are what span redaction of a tagged literal needs (the same rules
	// that classified it).
	bundle     literals.Bundle
	recipient  bool
	Provenance []string
}

// Call is the state one request carries through the stages.
type Call struct {
	Req   Request
	Token string
	Start time.Time

	Run    runRow
	Claims capability.Claims

	// Executor is the registered executor of the tool's server (never the caller's choice).
	Executor   string
	Pin        *registry.Definition
	Sinks      []sinkSpec
	ToolCallID string

	Args map[string]*argInfo
	// Approval is the validated approval of a resubmission; it endorses this call only and is
	// consumed in the decision transaction.
	Approval *approvals.Grant

	// Redacted holds the arguments rewritten by tag redaction (param -> JSON the tool receives);
	// RedactedReasons are the audit reasons TAG_REDACTED:<tag>:<param>.
	Redacted        map[string]any
	RedactedReasons []string

	Recipients map[string]any
	Input      map[string]any
	Engine     *policy.Engine
	// Authenticated is set once S1 verified the capability for this run. Only then can a denial
	// count toward the run's halt or change its state.
	Authenticated bool
	Decision      policy.Decision
	Latency       time.Duration
	// OutputLabel is the label of the stored output (trace summary only).
	OutputLabel *values.Label
}

func (c *Call) sink(param string) (sinkSpec, bool) {
	for _, s := range c.Sinks {
		if s.Param == param {
			return s, true
		}
	}
	return sinkSpec{}, false
}

var errNoBody = errors.New("empty body")

// ParseRequest decodes a request body strictly (unknown top-level fields are rejected).
func ParseRequest(raw []byte) (Request, error) {
	var r Request
	if len(bytes.TrimSpace(raw)) == 0 {
		return r, errNoBody
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Request{}, err
	}
	return r, nil
}
