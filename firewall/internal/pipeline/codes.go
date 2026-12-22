// Package pipeline is the firewall's decision pipeline S0-S7 (spec 11): one function per stage,
// each returning a *Deny, followed by the write-ahead audit row.
package pipeline

import (
	"slices"
	"strings"
)

// Stage-level codes produced by Go (the Rego produces the rest).
const (
	CodeUnauthenticated      = "UNAUTHENTICATED"
	CodeRunNotFound          = "RUN_NOT_FOUND"
	CodeRunHalted            = "RUN_HALTED"
	CodeStepAlreadyUsed      = "STEP_ALREADY_USED"
	CodeToolUnknown          = "TOOL_UNKNOWN"
	CodeToolQuarantined      = "TOOL_QUARANTINED"
	CodeToolChanged          = "TOOL_DEFINITION_CHANGED"
	CodeArgsInvalid          = "ARGS_INVALID"
	CodeValueNotFound        = "VALUE_NOT_FOUND"
	CodeValueExpired         = "VALUE_EXPIRED"
	CodeLabelFailed          = "LABEL_RESOLUTION_FAILED"
	CodePDPUnavailable       = "PDP_UNAVAILABLE"
	CodeAuditUnavailable     = "AUDIT_UNAVAILABLE"
	CodeBundleUnavailable    = "RUN_BUNDLE_UNAVAILABLE"
	CodeRegistryUnavail      = "REGISTRY_UNAVAILABLE"
	CodeCapabilityInvalid    = "CAPABILITY_INVALID"
	CodeValueUnavailable     = "VALUE_UNAVAILABLE"
	CodeRecipientUnparseable = "RECIPIENT_UNPARSEABLE"
	// Resubmission with an approval_id (S8).
	CodeApprovalRejected = "APPROVAL_REJECTED"
	CodeApprovalTimeout  = "APPROVAL_TIMEOUT"
	CodeApprovalMismatch = "APPROVAL_MISMATCH"
	CodeApprovalUnavail  = "APPROVAL_UNAVAILABLE"
	// CodeApprovalPending is not a denial: a resubmission while the approval is undecided is answered
	// pending_approval for the same approval (never persisted, never counted).
	CodeApprovalPending = "APPROVAL_PENDING"
	// The run's user refused, or did not answer, the confirmation of the call.
	CodeConfirmDeclined = "CONFIRM_DECLINED"
	CodeConfirmTimeout  = "CONFIRM_TIMEOUT"
	// CodeBalanceUnavailable: the company balance could not be read (infrastructure).
	CodeBalanceUnavailable = "BALANCE_UNAVAILABLE"
)

// Execution failure codes (tool_calls.error_code and the status=failed response). They follow an
// allow decision, so they are not denials and never count toward the halt.
const (
	CodeSandboxTimeout = "SANDBOX_TIMEOUT"
	// CodeSandboxUnavailable: the sandbox manager could not provide a sandbox (infrastructure).
	CodeSandboxUnavailable = "SANDBOX_UNAVAILABLE"
	CodeToolError          = "TOOL_ERROR"
	CodeExecutionFailed    = "EXECUTION_FAILED"
	// CodeOutputShapeMismatch: a field-labelled tool's wrapped output could not be read as the
	// annotated JSON shape, so nothing was stored.
	CodeOutputShapeMismatch = "OUTPUT_SHAPE_MISMATCH"
	// Recovery codes: a call found executing after a restart, and an external call whose result
	// never arrived.
	// CodeNotExecutable: the call is no longer decided (already failed by a sweep, say).
	CodeNotExecutable         = "CALL_NOT_EXECUTABLE"
	CodeExecInterrupted       = "EXECUTION_INTERRUPTED"
	CodeExternalResultTimeout = "EXTERNAL_RESULT_TIMEOUT"
)

// Deny is a stage failure: a machine code, internal reasons for the audit row, and the fixed
// message the planner may see. Internal detail never reaches the caller.
type Deny struct {
	Code    string
	Reasons []string // audit reasons, e.g. "SINK_INTEGRITY:to"
	Err     error    // logged, never returned to the caller
	Stage   string   // S1..S6, set by the pipeline
	Halt    bool     // halt the run (TOOL_DEFINITION_CHANGED)
	// PendingApproval/PendingToolCall: the answer is pending_approval for an existing approval.
	PendingApproval, PendingToolCall, PendingKind string
}

func (d *Deny) Error() string { return d.Code }

func deny(code string, err error, reasons ...string) *Deny {
	if len(reasons) == 0 {
		reasons = []string{code}
	}
	return &Deny{Code: code, Reasons: reasons, Err: err}
}

// safeMessages is the only text a blocked response carries besides the code (spec 12.2).
var safeMessages = map[string]string{
	CodeUnauthenticated:               "The caller is not authenticated.",
	CodeRunNotFound:                   "The run does not exist.",
	CodeStepAlreadyUsed:               "This step already has a call that is running, waiting for approval or finished.",
	CodeRunHalted:                     "This run is no longer active (it was halted or has ended).",
	CodeCapabilityInvalid:             "The capability token is missing or invalid.",
	"CAPABILITY_REVOKED":              "This run's capability was revoked.",
	"CAPABILITY_REVOKED_UNKNOWN":      "Revocation state cannot be checked, so the call is refused.",
	"BUDGET_EXCEEDED":                 "The run used up its tool call budget.",
	CodeToolUnknown:                   "The tool is not registered.",
	CodeToolQuarantined:               "The tool is quarantined pending review.",
	CodeToolChanged:                   "The tool definition changed since it was approved; the run was halted.",
	CodeRegistryUnavail:               "The tool registry cannot be checked, so the call is refused.",
	CodeArgsInvalid:                   "The arguments do not match the tool's schema.",
	CodeRecipientUnparseable:          "A recipient could not be understood as exactly one address, channel or account.",
	CodeValueUnavailable:              "A referenced value could not be read.",
	CodeValueNotFound:                 "A referenced value does not exist in this run.",
	CodeValueExpired:                  "A referenced value has expired and its content was removed.",
	CodeLabelFailed:                   "The security label of an argument could not be determined.",
	CodePDPUnavailable:                "The policy engine could not decide, so the call is refused.",
	CodeAuditUnavailable:              "The audit log is unavailable, so nothing runs.",
	CodeBundleUnavailable:             "The policy bundle this run is pinned to could not be loaded.",
	"SINK_INTEGRITY":                  "The recipient or target must come from your request or the directory, not from retrieved content.",
	"CONFIDENTIALITY_EXCEEDS_READERS": "The content may not be shared with these recipients.",
	"RECIPIENT_NOT_IN_REQUEST":        "A recipient was not named in your request, so the assistant may have guessed it. Please check it.",
	"URL_CONTAINS_NONPUBLIC_DATA":     "The URL would carry non-public data out of the system.",
	"TAG_DENIED":                      "The data carries a tag that may not go to this destination.",
	CodeTagRedactionUnsupported:       "The data must be redacted for this destination, which this tool cannot do.",
	CodeTagRedactionFailed:            "Tagged data in the arguments could not be removed for this destination.",
	CodeLLMConfidentialityExceeded:    "This value is too confidential to be read by a language model.",
	"CAPABILITY_CONSTRAINT":           "The call violates a limit of this run's capability.",
	"TOOL_NOT_IN_CAPABILITY":          "This run is not allowed to use that tool.",
	"GROUP_REQUIRED":                  "This tool is limited to certain groups, and you are not a member.",
	"RESOURCE_GROUP_REQUIRED":         "You can't read this item, or it doesn't exist.",
	"UNANNOTATED_HIGH_RISK_TOOL":      "The tool is high risk and has no safety annotation.",
	"TOOL_RISK_UNKNOWN":               "The tool's risk tier is unknown.",
	"INPUT_INCOMPLETE":                "The policy input was incomplete, so the call is refused.",
	CodeSandboxUnavailable:            "The sandbox for this tool could not be started, so the call was not run.",
	CodeSandboxTimeout:                "The tool did not finish in time; whether it ran is unknown, and the call was not retried.",
	CodeToolError:                     "The tool reported an error; its message is stored as an untrusted value.",
	CodeExecutionFailed:               "The call was allowed but could not be executed; it was not retried.",
	CodeOutputShapeMismatch:           "The tool's output did not have the shape its data labels describe, so it was not stored.",
	CodeNotExecutable:                 "The call is no longer in a state that can be executed.",
	CodeExecInterrupted:               "The firewall restarted while the call was running; whether it ran is unknown, and it was not retried.",
	CodeExternalResultTimeout:         "No result was posted for this externally executed call in time.",
	CodeApprovalRejected:              "An approver rejected this call.",
	CodeApprovalTimeout:               "The approval timed out; the call was not run.",
	CodeApprovalMismatch:              "The approval does not match this call (it may be unused, undecided, already used, or for different arguments).",
	CodeApprovalUnavail:               "The approval cannot be checked, so the call is refused.",
	CodeConfirmDeclined:               "You declined this call, so it was not run.",
	CodeConfirmTimeout:                "The confirmation timed out; the call was not run.",
	CodeBalanceUnavailable:            "The account balance cannot be checked, so the call is refused.",
	"INSUFFICIENT_FUNDS":              "The company account does not hold enough money for this transfer.",
	"AMOUNT_INVALID":                  "The amount must be a positive number with at most two decimals.",
	"CURRENCY_NOT_SUPPORTED":          "Only transfers in EUR are supported.",
	"approval_required":               "A human approval is required before this call runs.",
}

const genericMessage = "The call was blocked by policy."

// SafeMessage returns the fixed message for code.
func SafeMessage(code string) string {
	if m, ok := safeMessages[code]; ok {
		return m
	}
	return genericMessage
}

// codePriority orders reason codes: the first present one becomes the response code.
var codePriority = []string{
	"SINK_INTEGRITY", "CONFIDENTIALITY_EXCEEDS_READERS", "URL_CONTAINS_NONPUBLIC_DATA", "TAG_DENIED",
	"CAPABILITY_CONSTRAINT", "TOOL_NOT_IN_CAPABILITY", "GROUP_REQUIRED", "RESOURCE_GROUP_REQUIRED", "UNANNOTATED_HIGH_RISK_TOOL",
	"TOOL_RISK_UNKNOWN", "INPUT_INCOMPLETE",
	// the user's own mistakes, after every security verdict
	"AMOUNT_INVALID", "CURRENCY_NOT_SUPPORTED", "INSUFFICIENT_FUNDS",
}

// CodeOfReason strips the ":detail" suffix of a reason.
func CodeOfReason(r string) string {
	c, _, _ := strings.Cut(r, ":")
	return c
}

// PrimaryCode picks the response code from a set of reasons (priority list, then alphabetical).
func PrimaryCode(reasons []string) string {
	codes := make([]string, 0, len(reasons))
	for _, r := range reasons {
		codes = append(codes, CodeOfReason(r))
	}
	for _, p := range codePriority {
		if slices.Contains(codes, p) {
			return p
		}
	}
	if len(codes) == 0 {
		return CodePDPUnavailable // a deny without reasons is a broken decision: fail closed
	}
	slices.Sort(codes)
	return codes[0]
}
