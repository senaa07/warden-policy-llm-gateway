package pipeline

// Only policy denials count toward the 3-denial halt (user decision, spec 12.2 "replan within
// policy"): verdicts of the registry, argument and policy rules. Infrastructure failures still
// deny the call (fail closed, audited, logged) but never count, so an outage cannot halt runs.
//
// Denials of a call that did not authenticate for the run (S1 failures) never count either; that
// is enforced separately by Call.Authenticated.
var countsTowardHalt = map[string]bool{
	// registry (S2): the tool's status or definition
	CodeToolUnknown:     true,
	CodeToolQuarantined: true,
	CodeToolChanged:     true, // also halts immediately
	// arguments (S3)
	CodeArgsInvalid:          true,
	CodeValueNotFound:        true,
	CodeValueExpired:         true, // user decision: a ref to content retention removed counts like a missing one
	CodeRecipientUnparseable: true,
	// approvals (S8): a rejected approval is a human policy verdict and a mismatching approval is a
	// caller trying to reuse or alter one; a timeout and an unreadable approval are not content.
	CodeApprovalRejected: true,
	CodeApprovalMismatch: true,
	CodeApprovalTimeout:  false,
	CodeApprovalUnavail:  false,
	CodeApprovalPending:  false, // never persisted as a denial; listed so every approval code is classified
	// The user's answer to a confirmation counts like an approver's: a refusal does, silence does not.
	CodeConfirmDeclined: true,
	CodeConfirmTimeout:  false,

	// infrastructure: denied, but not counted
	CodeRegistryUnavail:          false,
	CodeValueUnavailable:         false,
	CodeLabelFailed:              false, // S4/S5 label and principal lookups are database reads
	CodePDPUnavailable:           false,
	CodeBundleUnavailable:        false,
	CodeBalanceUnavailable:       false,
	CodeAuditUnavailable:         false,
	"CAPABILITY_REVOKED_UNKNOWN": false,

	// execution outcomes after an allow: never denials, never counted
	CodeSandboxTimeout:        false,
	CodeSandboxUnavailable:    false,
	CodeToolError:             false,
	CodeNotStarted:            false,
	CodeToolReplyLost:         false,
	CodeResultNotSaved:        false,
	CodeExecutionFailed:       false,
	CodeNotExecutable:         false,
	CodeExecInterrupted:       false,
	CodeExternalResultTimeout: false,

	// data governance: TAG_DENIED is an OPA verdict (always counts, so it is not listed). A removal
	// the policy requires but the firewall cannot perform is a policy outcome too (user decision), so
	// repeated attempts to push tagged data out halt the run. Refusing a value read for an LLM is
	// not a tool-call decision (never counts).
	CodeTagRedactionUnsupported:    true,
	CodeTagRedactionFailed:         true,
	CodeLLMConfidentialityExceeded: false,
	CodeReaderDenied:               false, // a verdict on a content read, not a tool call

	// not decisions about this call's content
	CodeUnauthenticated:   false,
	CodeCapabilityInvalid: false,
	"CAPABILITY_REVOKED":  false,
	"BUDGET_EXCEEDED":     false,
	CodeRunNotFound:       false,
	CodeRunHalted:         false,
	CodeStepAlreadyUsed:   false, // a repeat of one step is a retry, not a policy verdict
}

// CountsTowardHalt reports whether a stage-level denial with this code counts. A code missing
// from the table does not count (a new infrastructure code must not halt runs by accident);
// the table test compares the table with a hand-written list, so a new code must be added to both.
func CountsTowardHalt(code string) bool { return countsTowardHalt[code] }

// countsDenial decides for one persisted deny: an OPA verdict (dn == nil) is always policy;
// a stage denial is looked up in the table.
func countsDenial(dn *Deny) bool {
	if dn == nil {
		return true
	}
	return CountsTowardHalt(dn.Code)
}
