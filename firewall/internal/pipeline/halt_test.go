package pipeline

import "testing"

// One table: every stage code is classified; an unknown one never counts.
func TestCountsTowardHalt(t *testing.T) {
	t.Run("classification_table", func(t *testing.T) {
		want := map[string]bool{
			CodeToolUnknown: true, CodeToolQuarantined: true, CodeToolChanged: true,
			CodeArgsInvalid: true, CodeValueNotFound: true, CodeValueExpired: true, CodeRecipientUnparseable: true,
			CodeApprovalRejected: true, CodeApprovalMismatch: true, CodeApprovalTimeout: false, CodeApprovalUnavail: false, CodeApprovalPending: false,
			CodeConfirmDeclined: true, CodeConfirmTimeout: false, CodeBalanceUnavailable: false,

			CodeRegistryUnavail: false, CodeValueUnavailable: false, CodeLabelFailed: false,
			CodePDPUnavailable: false, CodeBundleUnavailable: false, CodeAuditUnavailable: false,
			"CAPABILITY_REVOKED_UNKNOWN": false,

			CodeSandboxTimeout: false, CodeSandboxUnavailable: false, CodeToolError: false, CodeExecutionFailed: false,
			CodeNotStarted: false, CodeToolReplyLost: false, CodeResultNotSaved: false,
			CodeNotExecutable: false, CodeExecInterrupted: false, CodeExternalResultTimeout: false,

			CodeTagRedactionUnsupported: true, CodeTagRedactionFailed: true, CodeLLMConfidentialityExceeded: false, CodeReaderDenied: false,

			CodeUnauthenticated: false, CodeCapabilityInvalid: false, "CAPABILITY_REVOKED": false,
			"BUDGET_EXCEEDED": false, CodeRunNotFound: false, CodeRunHalted: false, CodeStepAlreadyUsed: false,
		}
		for code, counts := range want {
			got, listed := countsTowardHalt[code]
			if !listed {
				t.Errorf("%s has no entry in the halt table", code)
			}
			if got != counts || CountsTowardHalt(code) != counts {
				t.Errorf("%s: counts=%v want %v", code, got, counts)
			}
		}
		if len(countsTowardHalt) != len(want) {
			t.Errorf("table has %d entries, test lists %d: classify every new code", len(countsTowardHalt), len(want))
		}
		if CountsTowardHalt("SOMETHING_NEW") {
			t.Error("an unknown stage code must not count")
		}
	})
	t.Run("tag_denied_counts", func(t *testing.T) {
		// TAG_DENIED comes out of the Rego, so countsDenial(nil) (an OPA deny) applies: it counts.
		if !countsDenial(nil) {
			t.Fatal("an OPA deny, including TAG_DENIED, must count")
		}
		if PrimaryCode([]string{"TAG_DENIED:secret:body"}) != "TAG_DENIED" {
			t.Fatal("TAG_DENIED must be the response code")
		}
		if SafeMessage("TAG_DENIED") == genericMessage || SafeMessage(CodeLLMConfidentialityExceeded) == genericMessage {
			t.Fatal("new codes need a safe message")
		}
	})
	t.Run("opa_verdicts_count", func(t *testing.T) {
		if !countsDenial(nil) {
			t.Fatal("a policy (OPA) deny must count")
		}
		if countsDenial(&Deny{Code: CodePDPUnavailable}) || !countsDenial(&Deny{Code: CodeArgsInvalid}) {
			t.Fatal("stage denials are classified by code")
		}
	})
	t.Run("sandbox_unavailable_does_not_count", func(t *testing.T) {
		if CountsTowardHalt(CodeSandboxUnavailable) {
			t.Fatal("SANDBOX_UNAVAILABLE must not count toward the halt")
		}
		if CodeSandboxUnavailable != "SANDBOX_UNAVAILABLE" {
			t.Fatal(CodeSandboxUnavailable)
		}
		if v, listed := countsTowardHalt[CodeSandboxUnavailable]; !listed || v {
			t.Fatal("SANDBOX_UNAVAILABLE must be listed as false")
		}
	})
}
