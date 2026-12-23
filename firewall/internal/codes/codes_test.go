package codes

import "testing"

func TestCodes(t *testing.T) {
	for reason, want := range map[string]int{"TAG_DENIED": 403, "NOT_FOUND": 404, "TOOL_REPLY_LOST": 504, "SOMETHING_NEW": CutOff} {
		if got := Of(reason); got != want {
			t.Errorf("Of(%s) = %d, want %d", reason, got, want)
		}
	}
	if Ran("SOMETHING_NEW") != "unknown" || Ran("TAG_DENIED") != "no" || Known("SOMETHING_NEW") {
		t.Error("an unknown reason must count as may have run")
	}
	for _, c := range []struct {
		tool    string
		changes bool
		text    string
		want    string
	}{
		{"banking.schedule_transfer", true, "INSUFFICIENT_FUNDS: too little", "INSUFFICIENT_FUNDS"},
		{"mail.send_email", true, "INSUFFICIENT_FUNDS: too little", "TOOL_ERROR"},
		{"mail.send_email", true, "NOT_FOUND: no such mail", "TOOL_ERROR"},
		{"mail.send_email", true, "BACKEND_UNAVAILABLE: no answer", "BACKEND_UNAVAILABLE"},
		{"mail.read_message", false, "NOT_FOUND: no such mail", "NOT_FOUND"},
		{"mail.read_message", false, "CAPABILITY_REVOKED: renew it", "TOOL_ERROR"},
		{"mail.read_message", false, "NOT_FOUND", "TOOL_ERROR"},
	} {
		if got := FromTool(c.tool, c.changes, c.text); got != c.want {
			t.Errorf("FromTool(%s, %v, %q) = %s, want %s", c.tool, c.changes, c.text, got, c.want)
		}
	}
}
