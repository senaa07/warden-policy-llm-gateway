package pipeline

import "testing"

func TestCountsTowardHaltTable(t *testing.T) {
	want := map[string]bool{
		CodeToolUnknown: true, CodeToolQuarantined: true, CodeToolChanged: true,
		CodeArgsInvalid: true, CodeValueNotFound: true, CodeRecipientUnparseable: true,
		CodeApprovalRejected: true, CodeApprovalMismatch: true, CodeApprovalTimeout: false, CodeApprovalUnavail: false, CodeApprovalPending: false,

		CodeRegistryUnavail: false, CodeValueUnavailable: false, CodeLabelFailed: false,
		CodePDPUnavailable: false, CodeBundleUnavailable: false, CodeAuditUnavailable: false,
		"CAPABILITY_REVOKED_UNKNOWN": false,

		CodeSandboxTimeout: false, CodeToolError: false, CodeExecutionFailed: false,
		CodeNotExecutable: false, CodeExecInterrupted: false, CodeExternalResultTimeout: false,

		CodeUnauthenticated: false, CodeCapabilityInvalid: false, "CAPABILITY_REVOKED": false,
		"BUDGET_EXCEEDED": false, CodeRunNotFound: false, CodeRunHalted: false,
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
}

func TestOPAVerdictsAlwaysCount(t *testing.T) {
	if !countsDenial(nil) {
		t.Fatal("a policy (OPA) deny must count")
	}
	if countsDenial(&Deny{Code: CodePDPUnavailable}) || !countsDenial(&Deny{Code: CodeArgsInvalid}) {
		t.Fatal("stage denials are classified by code")
	}
}
