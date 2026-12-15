package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

var riskTiers = []string{"low", "medium", "high", "critical"}

// constraintKinds lists the constraint keys the Rego enforces and the YAML type each takes.
var constraintKinds = map[string]string{
	"to_domains":                  "strings",
	"url_allowlist":               "strings",
	"max_amount_without_approval": "number",
}

// validateData checks the parts of the bundle YAML the Rego reads. A value the Rego would
// silently ignore (a string where a number is needed, an approval mode it does not honour)
// is rejected here instead.
func validateData(d map[string]any) error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("policy: bundle: "+format, a...)) }

	tierOf := map[string]string{}
	if v, ok := d["risk_tiers"]; ok {
		m, isMap := v.(map[string]any)
		if !isMap {
			add("risk_tiers must be a map")
		}
		for tier, raw := range m {
			if !contains(riskTiers, tier) {
				add("risk_tiers: unknown tier %q", tier)
				continue
			}
			names, ok := stringList(raw)
			if !ok {
				add("risk_tiers.%s must be a list of tool names", tier)
			}
			for _, n := range names {
				if prev, dup := tierOf[n]; dup {
					add("tool %q is in both %s and %s", n, prev, tier)
				}
				tierOf[n] = tier
			}
		}
	}
	if v, ok := d["approval"]; ok {
		m, isMap := v.(map[string]any)
		if !isMap {
			add("approval must be a map")
		}
		for k, val := range m {
			switch k {
			case "critical":
				if val != "always" {
					add("approval.critical must be \"always\"")
				}
			case "high", "medium", "low":
				if val != "when_untrusted_in_sink" {
					add("approval.%s must be \"when_untrusted_in_sink\" (other modes are not enforced)", k)
				}
			case "four_eyes":
				if _, ok := stringList(val); !ok {
					add("approval.four_eyes must be a list of tool names")
				}
			case "external_mail_allowed_with_approval":
				if _, ok := val.(bool); !ok {
					add("approval.external_mail_allowed_with_approval must be a boolean")
				}
			default:
				add("approval: unknown key %q", k)
			}
		}
	}
	if v, ok := d["constraints"]; ok {
		m, isMap := v.(map[string]any)
		if !isMap {
			add("constraints must be a map")
		}
		tools := make([]string, 0, len(m))
		for t := range m {
			tools = append(tools, t)
		}
		sort.Strings(tools)
		for _, tool := range tools {
			cm, isMap := m[tool].(map[string]any)
			if !isMap {
				add("constraints.%s must be a map", tool)
				continue
			}
			for key, val := range cm {
				kind, known := constraintKinds[key]
				switch {
				case !known:
					add("constraints.%s: unknown constraint %q", tool, key)
				case kind == "strings":
					if l, ok := stringList(val); !ok || len(l) == 0 {
						add("constraints.%s.%s must be a non-empty list of strings", tool, key)
					}
				case kind == "number":
					n, ok := val.(json.Number)
					if f, err := n.Float64(); !ok || err != nil || f < 0 {
						add("constraints.%s.%s must be a number >= 0", tool, key)
					}
				}
			}
		}
	}
	if v, ok := d["org"]; ok {
		m, isMap := v.(map[string]any)
		if !isMap {
			add("org must be a map")
		}
		for k, val := range m {
			if _, ok := stringList(val); !ok {
				add("org.%s must be a list of strings", k)
			}
		}
	}
	return errors.Join(errs...)
}

func stringList(v any) ([]string, bool) {
	l, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(l))
	for _, e := range l {
		s, ok := e.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func contains(l []string, s string) bool {
	for _, e := range l {
		if e == s {
			return true
		}
	}
	return false
}
