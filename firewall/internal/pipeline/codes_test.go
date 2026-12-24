package pipeline

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/senaa07/warden/firewall/internal/codes"
)

// Every Code constant of the firewall, and every reason taken from a tool, is in the shared list and
// has its own message.
func TestEveryCodeIsListed(t *testing.T) {
	reasons := map[string]bool{}
	for _, dir := range []string{".", "../capability", "../approvals", "../sandbox"} {
		files, _ := filepath.Glob(dir + "/*.go")
		for _, name := range files {
			f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				v, ok := n.(*ast.ValueSpec)
				if !ok || len(v.Values) != 1 || !strings.HasPrefix(v.Names[0].Name, "Code") {
					return true
				}
				if lit, ok := v.Values[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					s, _ := strconv.Unquote(lit.Value)
					reasons[s] = reasons[s] || dir != "../sandbox" // the manager's reasons are only logged
				}
				return true
			})
		}
	}
	if len(reasons) < 40 || !reasons[CodeToolReplyLost] {
		t.Fatalf("constants not found: %v", reasons)
	}
	raw, err := os.ReadFile("../codes/codes.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		FromTools []string `json:"from_tools"`
		Trusted   map[string][]string
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, list := range doc.Trusted {
		doc.FromTools = append(doc.FromTools, list...)
	}
	for _, r := range doc.FromTools {
		reasons[r] = true
	}
	for r, message := range reasons {
		if !codes.Known(r) {
			t.Errorf("%s is not in codes.json", r)
		}
		if message && codes.Of(r) != 200 && SafeMessage(r) == genericMessage { // 200: no refusal
			t.Errorf("%s has no safe message", r)
		}
	}
}

func TestResultCodeInReplies(t *testing.T) {
	for _, c := range []struct {
		reply any
		want  string
	}{
		{Outcome{Status: StatusAllowed, OutputValueID: "v"}, `{"status":"allowed","output_value_id":"v","result_code":200}`},
		{Outcome{Status: StatusAllowed, ToolCallID: "tc"}, `{"status":"allowed","tool_call_id":"tc","result_code":202}`},
		{Outcome{Status: StatusPendingApproval}, `{"status":"pending_approval","result_code":202}`},
		{Outcome{Status: StatusBlocked, Code: "TAG_DENIED"}, `{"status":"blocked","code":"TAG_DENIED","result_code":403}`},
		{Outcome{Status: StatusFailed, Code: CodeToolReplyLost}, `{"status":"failed","code":"TOOL_REPLY_LOST","result_code":504}`},
		{ResultOutcome{Status: "succeeded"}, `{"status":"succeeded","tool_call_id":"","output_value_id":"","result_code":200}`},
		{ResultOutcome{Status: "failed", Code: CodeToolError}, `{"status":"failed","tool_call_id":"","output_value_id":"","code":"TOOL_ERROR","result_code":502}`},
		{StepResult{Outcome: "done"}, `{"outcome":"done","changes":false,"result_code":200}`},
		{StepResult{Outcome: "unknown"}, `{"outcome":"unknown","changes":false,"result_code":520}`},
		{StepResult{Outcome: "none"}, `{"outcome":"none","changes":false}`},
	} {
		if b, err := json.Marshal(c.reply); err != nil || string(b) != c.want {
			t.Errorf("%s %v, want %s", b, err, c.want)
		}
	}
}

// FastMCP puts its own words before the tool's reason.
func TestReasonFromTool(t *testing.T) {
	if got := reasonFromTool("mail.read_message", false, "Error executing tool read_message: NOT_FOUND: no mail"); got != "NOT_FOUND" {
		t.Error(got)
	}
	if got := reasonFromTool("mail.send_email", true, "Error executing tool send_email: NOT_FOUND: no mail"); got != CodeToolError {
		t.Error(got)
	}
}
