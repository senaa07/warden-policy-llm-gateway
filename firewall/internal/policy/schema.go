package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/senaa07/warden/firewall/internal/literals"
	"github.com/senaa07/warden/firewall/internal/values"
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
	if v, ok := d["tool_groups"]; ok {
		m, isMap := v.(map[string]any)
		if !isMap {
			add("tool_groups must be a map")
		}
		tools := make([]string, 0, len(m))
		for t := range m {
			tools = append(tools, t)
		}
		sort.Strings(tools)
		for _, tool := range tools {
			if _, known := tierOf[tool]; !known {
				add("tool_groups.%s: tool is not in risk_tiers", tool)
			}
			gs, ok := stringList(m[tool])
			if !ok || len(gs) == 0 {
				add("tool_groups.%s must be a non-empty list of group ids", tool)
			}
			for _, g := range gs {
				if !strings.HasPrefix(g, "group:") {
					add("tool_groups.%s: %q is not a group id", tool, g)
				}
			}
		}
	}
	if v, ok := d["payments"]; ok {
		checkToolList("payments", v, tierOf, add)
	}
	if v, ok := d["resource_groups"]; ok {
		checkResourceGroups(v, tierOf, add)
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
			case "confirm":
				checkToolList("approval.confirm", val, tierOf, add)
			case "four_eyes":
				if _, ok := stringList(val); !ok {
					add("approval.four_eyes must be a list of tool names")
				}
			case "critical_untrusted_sink":
				if val != "approval" && val != "deny" {
					add("approval.critical_untrusted_sink must be \"approval\" or \"deny\"")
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
	if v, ok := d["data_rules"]; ok {
		errs = append(errs, validateDataRules(v)...)
	}
	if v, ok := d["labels"]; ok {
		m, isMap := v.(map[string]any)
		if !isMap {
			add("labels must be a map")
		}
		for k, val := range m {
			if k != "enabled" {
				add("labels: unknown key %q", k)
			} else if _, ok := val.(bool); !ok {
				add("labels.enabled must be a boolean")
			}
		}
		if _, ok := m["enabled"]; isMap && !ok {
			add("labels.enabled is required when labels is present")
		}
	}
	return errors.Join(errs...)
}

// checkToolList validates a list of tool names that turns a rule on: a value the Rego would not
// match (not a list, empty, a tool outside risk_tiers) is rejected, never ignored.
func checkToolList(key string, v any, tierOf map[string]string, add func(string, ...any)) {
	l, ok := stringList(v)
	if !ok || len(l) == 0 {
		add("%s must be a non-empty list of tool names", key)
	}
	for _, n := range l {
		if _, known := tierOf[n]; !known {
			add("%s: tool %q is not in risk_tiers", key, n)
		}
	}
}

var (
	confLevels = []string{"public", "internal", "confidential", "restricted"}
	// tagTargets are the places a tag rule can name. Redaction and approval are only enforceable on
	// tool-call sinks; the LLM targets can only be denied.
	tagTargets      = []string{"external_recipient", "url", "cloud_llm", "local_llm", "any"}
	tagSinkTargets  = []string{"external_recipient", "url", "any"}
	tagRuleKeyKinds = map[string][]string{"deny_sinks": tagTargets, "redact_sinks": tagSinkTargets, "approval_sinks": tagSinkTargets}
)

// validateDataRules checks data_rules (tag rules and LLM confidentiality caps). A value the
// firewall can never act on is rejected (redact/approval on an LLM target, unknown keys, bad
// levels). Cloud-LLM rules (deny_sinks cloud_llm, llm_max_confidentiality.cloud) are accepted but
// enforced by design only: no M2/M3 path sends value content to a cloud model (the extractor is
// local, the planner sees metadata, answers are rendered without an LLM); see design 6.4.
func validateDataRules(v any) []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("policy: bundle: "+format, a...)) }
	m, ok := v.(map[string]any)
	if !ok {
		return []error{errors.New("policy: bundle: data_rules must be a map")}
	}
	for k, val := range m {
		switch k {
		case "cloud_llm_max_confidentiality":
			if s, ok := val.(string); !ok || !contains(confLevels, s) {
				add("data_rules.%s must be one of %v", k, confLevels)
			}
		case "llm_max_confidentiality":
			caps, ok := val.(map[string]any)
			if !ok {
				add("data_rules.llm_max_confidentiality must be a map with cloud and local")
				continue
			}
			for ck, cv := range caps {
				if ck != "cloud" && ck != "local" && ck != "local_declared" {
					add("data_rules.llm_max_confidentiality: unknown key %q", ck)
				} else if s, ok := cv.(string); !ok || !contains(confLevels, s) {
					add("data_rules.llm_max_confidentiality.%s must be one of %v", ck, confLevels)
				}
			}
			// local_declared (optional) is what a plan-declared extract read may reach: never below local.
			if d, present := caps["local_declared"]; present {
				ds, _ := d.(string)
				lo, _ := caps["local"].(string)
				if contains(confLevels, ds) && contains(confLevels, lo) && !values.WithinCap(lo, ds) {
					add("data_rules.llm_max_confidentiality.local_declared must not be below local")
				}
			}
			for _, need := range []string{"cloud", "local"} {
				if _, present := caps[need]; !present {
					add("data_rules.llm_max_confidentiality.%s is required", need)
				}
			}
		case "literal_terms":
			// Planner-literal sensitivity terms: a malformed list rejects the bundle (fail closed).
			if _, err := literals.ParseTerms(map[string]any{"literal_terms": val}); err != nil {
				add("%v", err)
			}
		case "tags":
			rules, ok := val.([]any)
			if !ok {
				add("data_rules.tags must be a list")
				continue
			}
			seen := map[string]bool{}
			for i, raw := range rules {
				rm, ok := raw.(map[string]any)
				if !ok {
					add("data_rules.tags[%d] must be a map", i)
					continue
				}
				tag, _ := rm["tag"].(string)
				switch {
				case !validTag(tag):
					add("data_rules.tags[%d].tag must be lowercase letters, digits, _ or -", i)
				case seen[tag]:
					add("data_rules.tags: duplicate rule for tag %q", tag)
				}
				seen[tag] = true
				for rk, rv := range rm {
					allowed, known := tagRuleKeyKinds[rk]
					if rk == "tag" {
						continue
					}
					if !known {
						add("data_rules.tags[%d]: unknown key %q", i, rk)
						continue
					}
					l, ok := stringList(rv)
					if !ok {
						add("data_rules.tags[%d].%s must be a list of sinks", i, rk)
						continue
					}
					for _, t := range l {
						if !contains(allowed, t) {
							add("data_rules.tags[%d].%s: %q is not one of %v", i, rk, t, allowed)
						}
					}
				}
			}
		default:
			add("data_rules: unknown key %q", k)
		}
	}
	// A bundle that lets a plan-declared read reach the local model above its plain cap must
	// keep secret data away from it with a tag rule: the cap never covers a secret tag.
	if caps, ok := m["llm_max_confidentiality"].(map[string]any); ok {
		if _, declared := caps["local_declared"]; declared && !deniesSecretToLocal(m["tags"]) {
			add("data_rules.llm_max_confidentiality.local_declared needs a tags rule for \"secret\" that denies local_llm or any")
		}
	}
	return errs
}

// deniesSecretToLocal reports whether the tag rules contain one for "secret" whose deny_sinks
// holds local_llm or any.
func deniesSecretToLocal(tags any) bool {
	rules, _ := tags.([]any)
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		if rm["tag"] != "secret" {
			continue
		}
		l, _ := stringList(rm["deny_sinks"])
		return contains(l, "local_llm") || contains(l, "any")
	}
	return false
}

func validTag(t string) bool { return values.ValidTag(t) }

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

// checkResourceGroups validates `resource_groups`: tool -> {arg, strip_leading?, items: item -> groups}.
// The tool must be in risk_tiers, the argument must be the one the Rego rule is written for, and
// every item needs a non-empty list of group ids, never a person. Whether a group exists is known
// only to the database, so Activate checks that (ResourceGroupIDs lists what to check).
func checkResourceGroups(v any, tierOf map[string]string, add func(string, ...any)) {
	m, isMap := v.(map[string]any)
	if !isMap {
		add("resource_groups must be a map")
		return
	}
	tools := make([]string, 0, len(m))
	for t := range m {
		tools = append(tools, t)
	}
	sort.Strings(tools)
	for _, tool := range tools {
		if _, known := tierOf[tool]; !known {
			add("resource_groups.%s: tool is not in risk_tiers", tool)
		}
		rule, ok := m[tool].(map[string]any)
		if !ok {
			add("resource_groups.%s must be a map", tool)
			continue
		}
		for k := range rule {
			if k != "arg" && k != "strip_leading" && k != "items" {
				add("resource_groups.%s: unknown key %q", tool, k)
			}
		}
		if arg, ok := rule["arg"].(string); !ok || arg == "" {
			add("resource_groups.%s.arg must be an argument name", tool)
		} else if !knownResourceArg(tool, arg) {
			add("resource_groups.%s: %q is not an argument of the tool", tool, arg)
		}
		if p, has := rule["strip_leading"]; has {
			if s, ok := p.(string); !ok || s == "" {
				add("resource_groups.%s.strip_leading must be a non-empty string", tool)
			}
		}
		items, ok := rule["items"].(map[string]any)
		if !ok || len(items) == 0 {
			add("resource_groups.%s.items must be a non-empty map", tool)
			continue
		}
		names := make([]string, 0, len(items))
		for n := range items {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			gs, ok := stringList(items[n])
			if !ok || len(gs) == 0 {
				add("resource_groups.%s.items.%s must be a non-empty list of group ids", tool, n)
			}
			for _, g := range gs {
				if !strings.HasPrefix(g, "group:") {
					add("resource_groups.%s.items.%s: %q is not a group id", tool, n, g)
				}
			}
		}
	}
}

// resourceArgs are the arguments of the tools a bundle may limit by item, by the tool's own name (the
// part after "<server>."). Another tool or argument is a bundle the policy has no rule for, so it is
// refused instead of silently doing nothing. The Rego is the second line: a call whose arguments are
// not exactly this one argument is denied.
var resourceArgs = map[string]string{"read_doc": "doc_id", "read_channel": "channel"}

func knownResourceArg(tool, arg string) bool {
	_, name, _ := strings.Cut(tool, ".")
	return resourceArgs[name] == arg
}

// ResourceGroupIDs lists the distinct group ids named in a bundle's resource_groups.
func ResourceGroupIDs(data map[string]any) []string {
	set := map[string]bool{}
	rg, _ := data["resource_groups"].(map[string]any)
	for _, r := range rg {
		rule, _ := r.(map[string]any)
		items, _ := rule["items"].(map[string]any)
		for _, v := range items {
			gs, _ := stringList(v)
			for _, g := range gs {
				set[g] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for g := range set {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}
