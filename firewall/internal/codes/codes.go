// Package codes holds the 18 result codes shared with the tools and the api (docs/result-codes.md).
// codes.json is a copy of the one in libs/warden_common; a test there compares them.
package codes

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// CutOff is the code of an unknown reason: the action may have run.
const CutOff = 520

//go:embed codes.json
var raw []byte

var (
	reasons   = map[string]int{}
	ran       = map[int]string{}
	fromTools []string
	trusted   map[string][]string
)

func init() {
	var doc struct {
		Codes []struct {
			Code int
			Name string
			Ran  string
		}
		Reasons   map[string][]string
		FromTools []string `json:"from_tools"`
		Trusted   map[string][]string
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		panic("codes.json: " + err.Error())
	}
	for _, c := range doc.Codes {
		reasons[c.Name], ran[c.Code] = c.Code, c.Ran
	}
	for k, list := range doc.Reasons {
		n, err := strconv.Atoi(k)
		if err != nil {
			panic("codes.json: " + err.Error())
		}
		for _, r := range list {
			reasons[r] = n
		}
	}
	fromTools, trusted = doc.FromTools, doc.Trusted
}

// Known reports whether the reason is in the list.
func Known(reason string) bool { _, ok := reasons[reason]; return ok }

// Of returns the code of a reason, CutOff for one that is not in the list.
func Of(reason string) int {
	if n, ok := reasons[reason]; ok {
		return n
	}
	return CutOff
}

// Ran says whether the action ran: yes, no or unknown.
func Ran(reason string) string { return ran[Of(reason)] }

// FromTool picks the reason out of a tool's own error text ("NOT_FOUND: ..."). The text is untrusted:
// only listed reasons count, and "it did not run" is believed only of a tool that changes nothing and
// of the bank, whose refusals are certain. Everything else is TOOL_ERROR, which may have run.
func FromTool(tool string, changes bool, text string) string {
	reason, _, ok := strings.Cut(text, ":")
	switch {
	case !ok:
	case slices.Contains(trusted[tool], reason):
		return reason
	case slices.Contains(fromTools, reason) && (!changes || Ran(reason) != "no"):
		return reason
	}
	return "TOOL_ERROR"
}
