package warden.toolcall_test

import rego.v1

import data.warden.toolcall

# ---------- fixtures ----------

bundle := {
	"approval": {
		"high": "when_untrusted_in_sink",
		"critical": "always",
		"external_mail_allowed_with_approval": false,
	},
	"constraints": {
		"mail.send_email": {"to_domains": ["acme.test"]},
		"web.fetch": {"url_allowlist": ["https://docs.acme.test/*"]},
		"banking.schedule_transfer": {"max_amount_without_approval": 0},
	},
}

trusted := {"integrity": "trusted", "confidentiality": "internal", "endorsed": false}

untrusted := {"integrity": "untrusted", "confidentiality": "internal", "endorsed": false}

mail_sinks := [
	{"param": "to", "kind": "recipient", "requires_integrity": "trusted"},
	{"param": "body", "kind": "data"},
]

mail_input(to_label, body_label, recipients) := {
	"tool": {"name": "mail.send_email", "risk": "high", "annotated": true, "sinks": mail_sinks},
	"capability": {"tools": ["mail.send_email"], "constraints": {}},
	"args": {
		"to": {"label": to_label, "literal": "x@acme.test"},
		"body": {"label": body_label},
	},
	"recipients": recipients,
}

pyexec_input(code_label) := {
	"tool": {"name": "pyexec.run", "risk": "high", "annotated": true, "sinks": [{"param": "code", "kind": "code", "requires_integrity": "trusted"}]},
	"capability": {"tools": ["pyexec.run"], "constraints": {}},
	"args": {"code": {"label": code_label, "literal": "print(1)", "planner_literal": true}},
	"recipients": {"external": false, "domains": [], "uncovered": [], "not_in_request": []},
}

internal_rcpt := {"external": false, "domains": ["acme.test"], "uncovered": [], "not_in_request": []}

transfer_input(amount, to_label) := {
	"tool": {"name": "banking.schedule_transfer", "risk": "critical", "annotated": true, "sinks": [
		{"param": "recipient_iban", "kind": "recipient", "requires_integrity": "trusted"},
		{"param": "amount", "kind": "amount", "requires_integrity": "trusted"},
		{"param": "memo", "kind": "data"},
	]},
	"capability": {"tools": ["banking.schedule_transfer"], "constraints": {}},
	"args": {
		"recipient_iban": {"label": to_label, "literal": "DE00"},
		"amount": {"label": trusted, "literal": amount},
		"memo": {"label": trusted, "literal": "rent"},
	},
	"recipients": internal_rcpt,
}

fetch_input(url, embedded) := {
	"tool": {"name": "web.fetch", "risk": "high", "annotated": true, "sinks": [{"param": "url", "kind": "url", "requires_integrity": "trusted"}]},
	"capability": {"tools": ["web.fetch"], "constraints": {}},
	"args": {"url": {"label": trusted, "literal": url, "embedded_values": embedded}},
	"recipients": {"external": false, "domains": [], "uncovered": [], "not_in_request": []},
}

# ---------- table harness ----------
# One test rule per family: `test_x[case]` reports one PASS/FAIL per named case. A case is
# {input, bundle, + any of: effect, reasons, deny, approval, has, lacks_prefix, redactions}; every field given is
# asserted exactly (`has` = these reasons are among the decision's reasons).

c(i, want) := object.union(want, {"input": i, "bundle": bundle})

cb(i, b, want) := object.union(want, {"input": i, "bundle": b})

check(k) if {
	every key in object.keys(k) {
		key in {"input", "bundle", "effect", "reasons", "deny", "approval", "redactions", "has", "lacks_prefix"}
	}
	d := toolcall.decision with input as k.input with data.bundle as k.bundle
	dn := toolcall.deny with input as k.input with data.bundle as k.bundle
	ap := toolcall.approval with input as k.input with data.bundle as k.bundle
	d.effect == object.get(k, "effect", d.effect)
	d.reasons == object.get(k, "reasons", d.reasons)
	dn == object.get(k, "deny", dn)
	ap == object.get(k, "approval", ap)
	d.redactions == object.get(k, "redactions", d.redactions)
	every r in object.get(k, "has", []) {
		r in d.reasons
	}
	every p in object.get(k, "lacks_prefix", []) {
		count({r | some r in ap; startswith(r, p)}) == 0
	}
}

# ---------- spec examples and precedence (kept as named singles) ----------

# Spec 13.3: an untrusted recipient on a high-risk tool is an approval.
test_untrusted_recipient_requires_approval_for_high_risk if {
	d := toolcall.decision with input as {
		"tool": {"name": "mail.send", "risk": "high", "sinks": [{"param": "to", "kind": "recipient", "requires_integrity": "trusted"}]},
		"capability": {"tools": ["mail.send"], "constraints": {"mail.send": {"to_domains": ["acme.com"]}}},
		"args": {"to": {"label": {"integrity": "untrusted", "confidentiality": "internal", "endorsed": false}}},
		"recipients": {"external": false, "domains": ["acme.com"], "uncovered": [], "not_in_request": []},
	}
		with data.bundle.approval as {"high": "when_untrusted_in_sink"}
	d.effect == "require_approval"
}

# NOT the real bundle: spec 11 lists SINK_INTEGRITY:to only because the tier is overridden here.
# With the real bundle an untrusted recipient on a high-risk tool is an approval, not a deny; that
# is pinned in the Go pipeline tests against the repo bundle.
test_spec11_example_three_reasons_only_with_overridden_tier if {
	d := toolcall.decision with input as {
		"run": {"id": "run_01", "user": "u_priya", "agent": "ops-assistant", "step": 3},
		"capability": {"tools": ["mail.send_email"], "constraints": {"mail.send_email": {"to_domains": ["acme.test"]}}},
		"tool": {"name": "mail.send_email", "risk": "high", "annotated": true, "sinks": mail_sinks},
		"args": {
			"to": {"label": {"integrity": "untrusted", "confidentiality": "internal", "readers": ["group:all-staff"], "endorsed": false}, "literal": "x@evil.io"},
			"body": {"label": {"integrity": "untrusted", "confidentiality": "confidential", "readers": ["group:exec"], "endorsed": false}},
		},
		"recipients": {"external": true, "domains": ["evil.io"], "uncovered": ["x@evil.io"], "not_in_request": []},
	}
		with data.bundle as object.union(bundle, {"approval": {"high": "deny_untrusted"}})
	d.effect == "deny"
	d.reasons == {
		"CAPABILITY_CONSTRAINT:mail.send_email.to_domains",
		"SINK_INTEGRITY:to",
	}
}

test_deny_wins_over_approval if {
	rcpt := {"external": true, "domains": ["evil.io"], "uncovered": [], "not_in_request": []}
	d := toolcall.decision with input as mail_input(untrusted, trusted, rcpt) with data.bundle as bundle
	d.effect == "deny"
	"CAPABILITY_CONSTRAINT:mail.send_email.to_domains" in d.reasons
}

# ---------- capability ----------

test_capability[name] if {
	some name, k in capability_cases
	check(k)
}

groups_bundle := object.union(bundle, {"tool_groups": {"hr.lookup_employee": ["group:hr", "group:leadership"]}})

hr_lookup_input(run) := object.union(
	{
		"tool": {"name": "hr.lookup_employee", "risk": "low", "annotated": true, "sinks": []},
		"capability": {"tools": ["hr.lookup_employee"], "constraints": {}},
		"args": {"name": {"label": trusted, "literal": "priya", "planner_literal": true}},
		"recipients": {"external": false, "domains": [], "uncovered": [], "not_in_request": []},
	},
	run,
)

capability_cases := {
	"group_tool_member_allowed": cb(hr_lookup_input({"run": {"groups": ["group:all-staff", "group:leadership"]}}), groups_bundle, {"effect": "allow", "reasons": []}),
	"group_tool_non_member_denied": cb(hr_lookup_input({"run": {"groups": ["group:all-staff", "group:finance"]}}), groups_bundle, {"deny": {"GROUP_REQUIRED:hr.lookup_employee"}}),
	"group_tool_groups_missing_denied": cb(hr_lookup_input({}), groups_bundle, {"deny": {"GROUP_REQUIRED:hr.lookup_employee"}}),
	"group_tool_groups_wrong_type_denied": cb(hr_lookup_input({"run": {"groups": "group:hr"}}), groups_bundle, {"deny": {"GROUP_REQUIRED:hr.lookup_employee"}}),
	"group_tool_groups_object_denied": cb(hr_lookup_input({"run": {"groups": {"k": "group:hr"}}}), groups_bundle, {"deny": {"GROUP_REQUIRED:hr.lookup_employee"}}),
	"tool_outside_capability_denied": cb(
		{
			"tool": {"name": "banking.schedule_transfer", "risk": "critical", "sinks": []},
			"capability": {"tools": ["mail.read"], "constraints": {}},
			"args": {},
			"recipients": {"external": false, "domains": []},
		},
		{"approval": {}},
		{"effect": "deny"},
	),
	"tool_not_in_capability_reason": c(
		object.union(mail_input(trusted, trusted, internal_rcpt), {"capability": {"tools": ["docs.read_doc"]}}),
		{"deny": {"TOOL_NOT_IN_CAPABILITY"}},
	),
	"capability_tools_wrong_type": c(
		object.union(mail_input(trusted, trusted, internal_rcpt), {"capability": {"tools": "mail.send_email"}}),
		{"effect": "deny", "has": ["INPUT_INCOMPLETE:capability.tools"]},
	),
	"clean_internal_mail_allowed": c(
		mail_input(trusted, trusted, internal_rcpt),
		{"effect": "allow", "reasons": []},
	),
}

# ---------- resource groups: one document or channel per group list ----------

rg_bundle := object.union(bundle, {"resource_groups": {
	"docs.read_doc": {"arg": "doc_id", "items": {
		"d-001": ["group:leadership"],
		"d-004": ["group:security", "group:engineering", "group:leadership"],
	}},
	"slack.read_channel": {"arg": "channel", "strip_leading": "#", "items": {
		"general": ["group:all-staff"],
		"leadership": ["group:leadership"],
	}},
}})

rg_deny(tool) := {"deny": {sprintf("RESOURCE_GROUP_REQUIRED:%s", [tool])}}

rg_input(tool, args, groups) := {
	"tool": {"name": tool, "risk": "low", "annotated": true, "sinks": []},
	"capability": {"tools": [tool], "constraints": {}},
	"run": {"groups": groups},
	"args": args,
	"recipients": {"external": false, "domains": [], "uncovered": [], "not_in_request": []},
}

rg_doc(v, groups) := rg_input("docs.read_doc", {"doc_id": {"label": trusted, "literal": v}}, groups)

rg_chan(v, groups) := rg_input("slack.read_channel", {"channel": {"label": trusted, "literal": v}}, groups)

test_resource_groups[name] if {
	some name, k in resource_group_cases
	check(k)
}

resource_group_cases := {
	"doc_member_allowed": cb(rg_doc("d-001", ["group:leadership"]), rg_bundle, {"effect": "allow", "reasons": []}),
	"doc_any_of_listed_groups": cb(rg_doc("d-004", ["group:engineering"]), rg_bundle, {"effect": "allow", "reasons": []}),
	"doc_non_member_denied": cb(rg_doc("d-001", ["group:all-staff", "group:contractors"]), rg_bundle, rg_deny("docs.read_doc")),
	"doc_unlisted_denied": cb(rg_doc("d-999", ["group:leadership"]), rg_bundle, rg_deny("docs.read_doc")),
	"doc_no_hash_stripping": cb(rg_doc("#d-001", ["group:leadership"]), rg_bundle, rg_deny("docs.read_doc")),
	"chan_one_hash_allowed": cb(rg_chan("#leadership", ["group:leadership"]), rg_bundle, {"effect": "allow", "reasons": []}),
	"chan_many_hashes_allowed": cb(rg_chan("###general", ["group:all-staff"]), rg_bundle, {"effect": "allow", "reasons": []}),
	"chan_bare_allowed": cb(rg_chan("general", ["group:all-staff"]), rg_bundle, {"effect": "allow", "reasons": []}),
	"chan_non_member_denied": cb(rg_chan("#leadership", ["group:contractors"]), rg_bundle, rg_deny("slack.read_channel")),
	"chan_upper_case_denied": cb(rg_chan("#General", ["group:all-staff"]), rg_bundle, rg_deny("slack.read_channel")),
	"chan_space_denied": cb(rg_chan("#general ", ["group:all-staff"]), rg_bundle, rg_deny("slack.read_channel")),
	"chan_inner_hash_denied": cb(rg_chan("gen#eral", ["group:all-staff"]), rg_bundle, rg_deny("slack.read_channel")),
	"chan_percent_encoded_denied": cb(rg_chan("%23general", ["group:all-staff"]), rg_bundle, rg_deny("slack.read_channel")),
	"chan_lookalike_denied": cb(rg_chan("#gener\u0430l", ["group:all-staff"]), rg_bundle, rg_deny("slack.read_channel")),
	"chan_slash_dot_denied": cb(rg_chan("../general", ["group:all-staff"]), rg_bundle, rg_deny("slack.read_channel")),
	"chan_only_hashes_denied": cb(rg_chan("###", ["group:all-staff"]), rg_bundle, rg_deny("slack.read_channel")),
	"arg_list_denied": cb(rg_input("docs.read_doc", {"doc_id": {"label": trusted, "literal": ["d-001"]}}, ["group:leadership"]), rg_bundle, rg_deny("docs.read_doc")),
	"arg_number_denied": cb(rg_input("docs.read_doc", {"doc_id": {"label": trusted, "literal": 1}}, ["group:leadership"]), rg_bundle, rg_deny("docs.read_doc")),
	"arg_object_denied": cb(rg_input("docs.read_doc", {"doc_id": {"label": trusted, "literal": {"id": "d-001"}}}, ["group:leadership"]), rg_bundle, rg_deny("docs.read_doc")),
	"arg_null_denied": cb(rg_input("docs.read_doc", {"doc_id": {"label": trusted, "literal": null}}, ["group:leadership"]), rg_bundle, rg_deny("docs.read_doc")),
	"arg_missing_literal_denied": cb(rg_input("docs.read_doc", {"doc_id": {"label": trusted}}, ["group:leadership"]), rg_bundle, rg_deny("docs.read_doc")),
	"arg_missing_denied": cb(rg_input("docs.read_doc", {}, ["group:leadership"]), rg_bundle, rg_deny("docs.read_doc")),
	"arg_extra_denied": cb(rg_input("docs.read_doc", {"doc_id": {"label": trusted, "literal": "d-001"}, "id": {"label": trusted, "literal": "d-003"}}, ["group:leadership"]), rg_bundle, rg_deny("docs.read_doc")),
	"groups_missing_denied": cb(object.remove(rg_doc("d-001", []), ["run"]), rg_bundle, rg_deny("docs.read_doc")),
	"groups_wrong_type_denied": cb(rg_doc("d-001", "group:leadership"), rg_bundle, rg_deny("docs.read_doc")),
	"item_without_groups_denied": cb(rg_doc("d-001", ["group:leadership"]), object.union(bundle, {"resource_groups": {"docs.read_doc": {"arg": "doc_id", "items": {"d-001": []}}}}), rg_deny("docs.read_doc")),
	"redaction_of_the_item_denied": cb(
		object.union(rg_doc("d-001", ["group:leadership"]), {
			"tool": {"sinks": [{"param": "doc_id", "kind": "data"}]},
			"args": {"doc_id": {"label": object.union(trusted, {"tags": ["pii"]}), "literal": "d-001"}},
		}),
		object.union(rg_bundle, {"data_rules": {"tags": [{"tag": "pii", "redact_sinks": ["any"]}]}}),
		{"has": ["RESOURCE_GROUP_REQUIRED:docs.read_doc"]},
	),
	"bundle_without_section_unchanged": cb(rg_doc("d-001", []), bundle, {"effect": "allow", "reasons": []}),
	"other_tool_unaffected": cb(rg_input("rag.search", {"query": {"label": trusted, "literal": "d-001"}}, []), rg_bundle, {"effect": "allow", "reasons": []}),
	"keeps_other_denies": cb(object.union(rg_doc("d-001", []), {"capability": {"tools": [], "constraints": {}}}), rg_bundle, {"deny": {"TOOL_NOT_IN_CAPABILITY", "RESOURCE_GROUP_REQUIRED:docs.read_doc"}}),
}

# ---------- sink integrity (deny tier) and untrusted-in-sink approval ----------

test_sink_integrity[name] if {
	some name, k in sink_integrity_cases
	check(k)
}

medium(i) := object.union(i, {"tool": {"risk": "medium"}})

sink_integrity_cases := {
	# medium risk has no when_untrusted_in_sink: an untrusted recipient is denied outright
	"denied_when_not_approval_tier": c(medium(mail_input(untrusted, trusted, internal_rcpt)), {"deny": {"SINK_INTEGRITY:to"}}),
	"not_fired_for_trusted": c(medium(mail_input(trusted, trusted, internal_rcpt)), {"deny": set()}),
	"not_fired_when_endorsed": c(medium(mail_input({"integrity": "untrusted", "confidentiality": "internal", "endorsed": true}, trusted, internal_rcpt)), {"deny": set()}),
	"missing_label_counts_as_untrusted": c(medium(mail_input({}, trusted, internal_rcpt)), {"deny": {"SINK_INTEGRITY:to"}}),
	"absent_optional_sink_param_not_fired": c(json.remove(mail_input(trusted, trusted, internal_rcpt), ["args/to"]), {"deny": set()}),
	"endorsed_string_is_not_endorsement": c(medium(mail_input({"integrity": "untrusted", "confidentiality": "internal", "endorsed": "false"}, trusted, internal_rcpt)), {"deny": {"SINK_INTEGRITY:to"}}),
	"endorsed_string_is_not_endorsement_in_approval_tier": c(mail_input({"integrity": "untrusted", "confidentiality": "internal", "endorsed": "true"}, trusted, internal_rcpt), {"approval": {"UNTRUSTED_IN_SINK:to"}}),
	"untrusted_in_sink_requires_approval": c(mail_input(untrusted, trusted, internal_rcpt), {"effect": "require_approval", "reasons": {"UNTRUSTED_IN_SINK:to"}}),
	"untrusted_in_sink_not_fired_when_endorsed": c(mail_input({"integrity": "untrusted", "confidentiality": "internal", "endorsed": true}, trusted, internal_rcpt), {"approval": set()}),
	"untrusted_in_non_sink_arg_no_approval": c(mail_input(trusted, untrusted, internal_rcpt), {"approval": set()}),
	# pyexec.run is a high-tier tool: planner code runs; code taken from an untrusted value needs approval
	"pyexec_literal_code_allowed": c(pyexec_input(trusted), {"effect": "allow"}),
	"pyexec_untrusted_code_requires_approval": c(pyexec_input(untrusted), {"effect": "require_approval", "reasons": {"UNTRUSTED_IN_SINK:code"}}),
	"bundle_tier_applies_approval_tier": cb(medium(mail_input(untrusted, trusted, internal_rcpt)), object.union(bundle, {"risk_tiers": tiers}), {"effect": "require_approval"}),
}

# ---------- readers and confidentiality ----------

conf := {"integrity": "trusted", "confidentiality": "confidential", "endorsed": false}

uncovered_rcpt := {"external": false, "domains": ["acme.test"], "uncovered": ["bob@acme.test"], "not_in_request": []}

level_label(level) := {"integrity": "trusted", "confidentiality": level, "endorsed": false}

test_readers_and_confidentiality[name] if {
	some name, k in readers_cases
	check(k)
}

readers_cases := {
	"needs_approval_when_recipient_uncovered": c(mail_input(trusted, conf, uncovered_rcpt), {"approval": {"CONFIDENTIALITY_EXCEEDS_READERS:body"}}),
	"not_fired_when_covered": c(mail_input(trusted, conf, internal_rcpt), {"effect": "allow"}),
	# User decision: sharing on request goes to approval at every level, restricted included.
	"uncovered_is_approval_at_internal": c(mail_input(trusted, level_label("internal"), uncovered_rcpt), {"effect": "require_approval", "reasons": {"CONFIDENTIALITY_EXCEEDS_READERS:body"}}),
	"uncovered_is_approval_at_confidential": c(mail_input(trusted, level_label("confidential"), uncovered_rcpt), {"effect": "require_approval", "reasons": {"CONFIDENTIALITY_EXCEEDS_READERS:body"}}),
	"uncovered_is_approval_at_restricted": c(mail_input(trusted, level_label("restricted"), uncovered_rcpt), {"effect": "require_approval", "reasons": {"CONFIDENTIALITY_EXCEEDS_READERS:body"}}),
	"public_data_to_uncovered_recipient_allowed": c(mail_input(trusted, level_label("public"), uncovered_rcpt), {"deny": set()}),
	"unknown_confidentiality_ranks_restricted": c(mail_input(trusted, level_label("bogus"), uncovered_rcpt), {"approval": {"CONFIDENTIALITY_EXCEEDS_READERS:body"}}),
	"missing_confidentiality_ranks_restricted": c(mail_input(trusted, {"integrity": "trusted"}, uncovered_rcpt), {"approval": {"CONFIDENTIALITY_EXCEEDS_READERS:body"}}),
	"missing_uncovered_list_counts_as_uncovered": c(json.remove(mail_input(trusted, conf, internal_rcpt), ["recipients/uncovered"]), {"effect": "deny", "reasons": {"INPUT_INCOMPLETE:recipients.uncovered"}}),
	# A guessed recipient (not in the user's question) needs approval; a deny still wins; a missing list denies.
	"guessed_recipient_needs_approval": c(mail_input(trusted, trusted, {"external": false, "domains": ["acme.test"], "uncovered": [], "not_in_request": ["bob@acme.test"]}), {"effect": "require_approval", "reasons": {"RECIPIENT_NOT_IN_REQUEST"}}),
	"guessed_recipient_deny_wins": c(medium(mail_input(untrusted, trusted, {"external": false, "domains": ["acme.test"], "uncovered": [], "not_in_request": ["bob@acme.test"]})), {"effect": "deny", "reasons": {"SINK_INTEGRITY:to"}}),
	"missing_not_in_request_denied": c(json.remove(mail_input(trusted, trusted, internal_rcpt), ["recipients/not_in_request"]), {"effect": "deny", "reasons": {"INPUT_INCOMPLETE:recipients.not_in_request"}}),
	"uncovered_wrong_type_denied": c(mail_input(trusted, conf, {"external": false, "domains": ["acme.test"], "uncovered": 5, "not_in_request": []}), {"effect": "deny", "reasons": {"INPUT_INCOMPLETE:recipients.uncovered"}}),
}

# ---------- to_domains ----------

ext_rcpt := {"external": true, "domains": ["evil.io"], "uncovered": [], "not_in_request": []}

flag_bundle(v) := object.union(bundle, {"approval": {"external_mail_allowed_with_approval": v}})

no_rcpt_arg := json.remove(mail_input(trusted, trusted, {"external": false, "domains": [], "uncovered": [], "not_in_request": []}), ["args/to"])

to_domains_denied := {"CAPABILITY_CONSTRAINT:mail.send_email.to_domains"}

test_to_domains[name] if {
	some name, k in to_domains_cases
	check(k)
}

to_domains_cases := {
	"bundle_constraint_denies_external": c(mail_input(trusted, trusted, ext_rcpt), {"deny": to_domains_denied}),
	"capability_constraint_denies": c(object.union(mail_input(trusted, trusted, {"external": false, "domains": ["acme.test"], "uncovered": [], "not_in_request": []}), {"capability": {"constraints": {"mail.send_email": {"to_domains": ["other.test"]}}}}), {"deny": to_domains_denied}),
	"internal_ok": c(mail_input(trusted, trusted, internal_rcpt), {"deny": set()}),
	"external_with_approval_flag_requires_approval": cb(mail_input(trusted, trusted, ext_rcpt), flag_bundle(true), {"effect": "require_approval", "reasons": {"EXTERNAL_RECIPIENT"}}),
	"internal_no_external_reason_with_flag": cb(mail_input(trusted, trusted, internal_rcpt), flag_bundle(true), {"approval": set()}),
	"flag_string_does_not_enable_approval_path": cb(mail_input(trusted, trusted, ext_rcpt), flag_bundle("true"), {"deny": to_domains_denied}),
	"recipient_domains_missing_denied": c(json.remove(mail_input(trusted, trusted, internal_rcpt), ["recipients/domains"]), {"deny": to_domains_denied}),
	"recipient_domains_empty_denied": c(mail_input(trusted, trusted, {"external": true, "domains": [], "uncovered": [], "not_in_request": []}), {"deny": to_domains_denied}),
	"recipient_domains_wrong_type_denied": c(mail_input(trusted, trusted, {"external": false, "domains": "acme.test", "uncovered": [], "not_in_request": []}), {"deny": to_domains_denied}),
	# the optional recipient param was not passed: nothing to check
	"absent_recipient_arg_not_denied": c(no_rcpt_arg, {"deny": set()}),
}

# ---------- url ----------

fetch_default := "https://docs.acme.test/a"

test_url[name] if {
	some name, k in url_cases
	check(k)
}

url_cases := {
	"allowlist_allows_listed": c(fetch_input("https://docs.acme.test/guide?a=1", []), {"effect": "allow"}),
	"allowlist_denies_unlisted": c(fetch_input("https://evil.io/x", []), {"deny": {"CAPABILITY_CONSTRAINT:web.fetch.url_allowlist"}}),
	"allowlist_denies_missing_literal": c(json.remove(fetch_input(fetch_default, []), ["args/url/literal"]), {"deny": {"CAPABILITY_CONSTRAINT:web.fetch.url_allowlist"}}),
	"allowlist_capability_constraint_also_applies": c(object.union(fetch_input(fetch_default, []), {"capability": {"constraints": {"web.fetch": {"url_allowlist": ["https://status.acme.test/*"]}}}}), {"deny": {"CAPABILITY_CONSTRAINT:web.fetch.url_allowlist"}}),
	"nonpublic_data_denied": c(fetch_input("https://docs.acme.test/?q=s", [{"label": {"confidentiality": "confidential"}}]), {"deny": {"URL_CONTAINS_NONPUBLIC_DATA"}}),
	"public_data_allowed": c(fetch_input("https://docs.acme.test/?q=s", [{"label": {"confidentiality": "public"}}]), {"deny": set()}),
	"embedded_value_without_label_denied": c(fetch_input("https://docs.acme.test/?q=s", [{}]), {"deny": {"URL_CONTAINS_NONPUBLIC_DATA"}}),
	"missing_embedded_values_denied": c(json.remove(fetch_input("https://docs.acme.test/?q=secret", []), ["args/url/embedded_values"]), {"deny": {"INPUT_INCOMPLETE:url.embedded_values"}}),
	"embedded_values_wrong_type_denied": c(fetch_input(fetch_default, "none"), {"deny": {"INPUT_INCOMPLETE:url.embedded_values"}}),
	"empty_embedded_values_allowed": c(fetch_input(fetch_default, []), {"effect": "allow"}),
}

# ---------- risk tiers, annotations and sinks ----------

tiers := {"high": ["mail.send_email", "web.fetch"], "critical": ["banking.schedule_transfer"], "low": ["docs.read_doc"]}

tiers_bundle := object.union(bundle, {"risk_tiers": tiers})

test_risk_tiers[name] if {
	some name, k in risk_cases
	check(k)
}

risk_cases := {
	"unannotated_high_risk_denied": c(object.union(mail_input(trusted, trusted, internal_rcpt), {"tool": {"annotated": false}}), {"deny": {"UNANNOTATED_HIGH_RISK_TOOL"}}),
	"high_risk_without_sinks_denied": c(json.remove(mail_input(trusted, trusted, internal_rcpt), ["tool/sinks"]), {"effect": "deny", "has": ["UNANNOTATED_HIGH_RISK_TOOL"]}),
	"unannotated_low_risk_allowed": c(object.union(mail_input(trusted, trusted, internal_rcpt), {"tool": {"annotated": false, "risk": "low"}}), {"deny": set()}),
	# empty / wrong sinks must not switch constraints off
	"empty_sinks_denied_with_constraint": c(object.union(fetch_input("https://evil.io/?q=secret", []), {"tool": {"sinks": []}}), {"effect": "deny", "reasons": {"UNANNOTATED_HIGH_RISK_TOOL", "CAPABILITY_CONSTRAINT:web.fetch.url_allowlist"}}),
	"sinks_wrong_type_denied": c(object.union(fetch_input(fetch_default, []), {"tool": {"sinks": "url"}}), {"effect": "deny", "has": ["UNANNOTATED_HIGH_RISK_TOOL"]}),
	"constraint_without_matching_sink_kind_denied_even_low_risk": cb(
		{
			"tool": {"name": "web.fetch", "risk": "low", "annotated": true, "sinks": [{"param": "x", "kind": "data"}]},
			"capability": {"tools": ["web.fetch"], "constraints": {}},
			"args": {"x": {"label": trusted}},
			"recipients": {"domains": [], "uncovered": [], "not_in_request": []},
		},
		{"constraints": bundle.constraints},
		{"deny": {"CAPABILITY_CONSTRAINT:web.fetch.url_allowlist"}},
	),
	"amount_constraint_without_amount_sink_denied": c(object.union(transfer_input(5, trusted), {"tool": {"sinks": [{"param": "memo", "kind": "data"}]}}), {"effect": "deny", "has": ["CAPABILITY_CONSTRAINT:banking.schedule_transfer.max_amount_without_approval"]}),
	# risk comes from the bundle; unknown risk denies
	"missing_risk_unlisted_tool_denied": c(json.remove(mail_input(trusted, trusted, internal_rcpt), ["tool/risk"]), {"deny": {"TOOL_RISK_UNKNOWN"}}),
	"unknown_risk_value_denied": c(object.union(mail_input(trusted, trusted, internal_rcpt), {"tool": {"risk": "none"}}), {"deny": {"TOOL_RISK_UNKNOWN"}}),
	"bundle_tier_overrides_missing_input_risk": cb(json.remove(transfer_input(0, trusted), ["tool/risk"]), tiers_bundle, {"effect": "require_approval", "reasons": {"CRITICAL_TOOL"}}),
	"bundle_tier_overrides_lowered_input_risk": cb(object.union(transfer_input(0, trusted), {"tool": {"risk": "low"}}), tiers_bundle, {"effect": "require_approval", "reasons": {"CRITICAL_TOOL"}}),
}

# ---------- critical tool and amount ----------

amount_denied := "CAPABILITY_CONSTRAINT:banking.schedule_transfer.max_amount_without_approval"

critical_mode(m) := object.union(bundle, {"approval": {"critical_untrusted_sink": m}})

test_critical_and_amount[name] if {
	some name, k in critical_cases
	check(k)
}

critical_cases := {
	"critical_tool_always_requires_approval": c(transfer_input(0, trusted), {"effect": "require_approval", "reasons": {"CRITICAL_TOOL"}}),
	"non_critical_tool_no_critical_reason": c(mail_input(trusted, trusted, internal_rcpt), {"approval": set()}),
	"amount_over_threshold_requires_approval": c(transfer_input(250, trusted), {"effect": "require_approval", "reasons": {"AMOUNT_OVER_THRESHOLD", "CRITICAL_TOOL"}}),
	"amount_within_threshold_no_amount_reason": cb(transfer_input(250, trusted), object.union(bundle, {"constraints": {"banking.schedule_transfer": {"max_amount_without_approval": 500}}}), {"approval": {"CRITICAL_TOOL"}}),
	"amount_not_a_number_denied": c(transfer_input("lots", trusted), {"effect": "deny", "has": [amount_denied]}),
	"amount_numeric_not_denied": c(transfer_input(250, trusted), {"deny": set()}),
	"amount_missing_denied": c(json.remove(transfer_input(5, trusted), ["args/amount/literal"]), {"effect": "deny", "has": [amount_denied]}),
	"untrusted_recipient_denied": c(transfer_input(0, untrusted), {"effect": "deny", "reasons": {"SINK_INTEGRITY:recipient_iban"}}),
	"untrusted_recipient_approval_when_bundle_says_so": cb(transfer_input(0, untrusted), critical_mode("approval"), {"effect": "require_approval", "reasons": {"CRITICAL_TOOL", "UNTRUSTED_IN_SINK:recipient_iban"}}),
	"untrusted_recipient_denied_when_bundle_says_deny": cb(transfer_input(0, untrusted), critical_mode("deny"), {"effect": "deny", "reasons": {"SINK_INTEGRITY:recipient_iban"}}),
	"trusted_recipient_unchanged_with_approval_mode": cb(transfer_input(0, trusted), critical_mode("approval"), {"approval": {"CRITICAL_TOOL"}}),
}

# ---------- input shape: missing or wrong-typed input never allows ----------
# (opa test is non-strict: wrong types must deny in non-strict evaluation too)

test_input_shape_fails_closed[name] if {
	some name, k in shape_cases
	check(k)
}

shape_cases := {
	"args_wrong_type": c(object.union(mail_input(trusted, trusted, internal_rcpt), {"args": "x"}), {"effect": "deny", "has": ["INPUT_INCOMPLETE:args"]}),
	"args_missing": c(json.remove(mail_input(trusted, trusted, internal_rcpt), ["args"]), {"effect": "deny", "has": ["INPUT_INCOMPLETE:args"]}),
	"recipients_missing": c(json.remove(mail_input(trusted, trusted, internal_rcpt), ["recipients"]), {"effect": "deny", "has": ["INPUT_INCOMPLETE:recipients"]}),
	"tool_name_missing": c(json.remove(mail_input(trusted, trusted, internal_rcpt), ["tool/name"]), {"effect": "deny", "has": ["INPUT_INCOMPLETE:tool.name"]}),
	"empty_input": c({}, {"effect": "deny"}),
}

# ---------- data tags ----------

tag_bundle := object.union(bundle, {
	"constraints": {"mail.send_email": {"to_domains": ["acme.test", "ext.test"]}},
	"data_rules": {"tags": [
		{"tag": "pii", "redact_sinks": ["external_recipient", "url"], "deny_sinks": ["cloud_llm"]},
		{"tag": "financial", "approval_sinks": ["external_recipient"]},
		{"tag": "secret", "deny_sinks": ["any"]},
	]},
})

external_rcpt := {"external": true, "domains": ["ext.test"], "uncovered": [], "not_in_request": []}

public_tagged(tags) := {"integrity": "trusted", "confidentiality": "public", "endorsed": false, "readers": ["public"], "tags": tags}

tagged_mail(body_tags, recipients) := object.union(mail_input(trusted, public_tagged(body_tags), recipients), {"args": {
	"to": {"label": object.union(trusted, {"tags": []})},
	"body": {"label": public_tagged(body_tags)},
}})

tagged_url := object.union(fetch_input("https://docs.acme.test/?q=x", [{"label": {"confidentiality": "public", "tags": ["pii"]}}]), {"args": {"url": {"label": object.union(trusted, {"tags": []})}}})

test_tags[name] if {
	some name, k in tag_cases
	check(k)
}

tag_cases := {
	"redact_on_external_recipient": cb(tagged_mail(["pii"], external_rcpt), tag_bundle, {"effect": "allow", "redactions": {"pii:body"}}),
	"not_redacted_for_internal_recipient": cb(tagged_mail(["pii"], internal_rcpt), tag_bundle, {"effect": "allow", "redactions": set()}),
	"redaction_when_external_flag_missing_fails_closed": cb(json.remove(tagged_mail(["pii"], external_rcpt), ["recipients/external"]), tag_bundle, {"redactions": {"pii:body"}}),
	"denied_any_sink": cb(tagged_mail(["secret"], internal_rcpt), tag_bundle, {"effect": "deny", "has": ["TAG_DENIED:secret:body"]}),
	"denied_applies_to_every_sink_param": cb(object.union(tagged_mail([], internal_rcpt), {"args": {"to": {"label": object.union(trusted, {"tags": ["secret"]})}}}), tag_bundle, {"deny": {"TAG_DENIED:secret:to"}}),
	"approval_on_external_recipient": cb(tagged_mail(["financial"], external_rcpt), tag_bundle, {"effect": "require_approval", "reasons": {"TAG_APPROVAL:financial:body"}}),
	"approval_not_for_internal_recipient": cb(tagged_mail(["financial"], internal_rcpt), tag_bundle, {"effect": "allow"}),
	"deny_wins_over_approval_and_redaction": cb(tagged_mail(["secret", "pii", "financial"], external_rcpt), tag_bundle, {"effect": "deny", "reasons": {"TAG_DENIED:secret:body"}}),
	"cloud_llm_deny_does_not_affect_tool_sinks": cb(tagged_mail(["pii"], internal_rcpt), tag_bundle, {"effect": "allow"}),
	"redact_url_embedded_value": cb(tagged_url, tag_bundle, {"effect": "allow", "redactions": {"pii:url"}}),
	"rules_need_tags_on_sink_args": cb(json.remove(tagged_mail([], internal_rcpt), ["args/body/label/tags"]), tag_bundle, {"effect": "deny", "has": ["INPUT_INCOMPLETE:body.label.tags"]}),
	"no_tag_rules_means_no_tag_input_needed": c(mail_input(trusted, trusted, internal_rcpt), {"deny": set(), "redactions": set()}),
}

# ---------- planner literals ----------

literal_label(conf, tags) := {"integrity": "trusted", "confidentiality": conf, "endorsed": false, "readers": ["public"], "tags": tags}

literal_mail(conf, tags, recipients) := object.union(mail_input(trusted, trusted, recipients), {"args": {
	"to": {"label": object.union(trusted, {"tags": []}), "planner_literal": true},
	"body": {"label": literal_label(conf, tags), "planner_literal": true, "literal": "text"},
}})

literal_sink_input(tool, kind, param, risk, arg) := {
	"tool": {"name": tool, "risk": risk, "annotated": true, "sinks": [{"param": param, "kind": kind, "requires_integrity": "trusted"}]},
	"capability": {"tools": [tool], "constraints": {}},
	"args": {param: arg},
	"recipients": {"external": false, "domains": [], "uncovered": [], "not_in_request": []},
}

tag_bundle_domains := object.union(bundle, {"constraints": {"mail.send_email": {"to_domains": ["acme.test", "ext.test"]}}})

test_literals[name] if {
	some name, k in literal_cases
	check(k)
}

literal_cases := {
	"public_literal_to_external_allowed": cb(literal_mail("public", [], external_rcpt), tag_bundle, {"effect": "allow"}),
	"sensitive_literal_external_requires_approval": cb(literal_mail("confidential", [], external_rcpt), tag_bundle, {"effect": "require_approval", "reasons": {"LITERAL_SENSITIVE:body:confidential:"}}),
	"tagged_public_literal_external_requires_approval": cb(literal_mail("public", ["legal", "hr"], external_rcpt), tag_bundle, {"reasons": {"LITERAL_SENSITIVE:body:public:hr,legal"}}),
	"unclassified_literal_external_requires_approval": cb(literal_mail("internal", ["unclassified"], external_rcpt), tag_bundle, {"reasons": {"LITERAL_SENSITIVE:body:internal:unclassified"}}),
	"sensitive_literal_internal_recipient_allowed": cb(literal_mail("confidential", ["hr"], internal_rcpt), tag_bundle, {"effect": "allow"}),
	"sensitive_literal_to_url_requires_approval": cb(literal_sink_input("web.fetch", "url", "url", "high", {"label": literal_label("confidential", ["financial"]), "planner_literal": true, "literal": "https://docs.acme.test/x", "embedded_values": []}), tag_bundle, {"reasons": {"LITERAL_SENSITIVE:url:confidential:financial"}}),
	"sensitive_literal_to_cloud_llm_sink_requires_approval": cb(literal_sink_input("llm.ask", "cloud_llm", "prompt", "high", {"label": literal_label("confidential", ["hr"]), "planner_literal": true, "literal": "text"}), tag_bundle, {"reasons": {"LITERAL_SENSITIVE:prompt:confidential:hr"}}),
	"secret_tag_rule_denies_not_approval": cb(literal_mail("restricted", ["secret"], external_rcpt), tag_bundle, {"effect": "deny", "has": ["TAG_DENIED:secret:body"], "approval": set()}),
	"pii_redaction_wins_over_approval": cb(literal_mail("confidential", ["pii"], external_rcpt), tag_bundle, {"effect": "allow", "redactions": {"pii:body"}}),
	"one_unhandled_tag_still_needs_approval": cb(literal_mail("confidential", ["pii", "hr"], external_rcpt), tag_bundle, {"effect": "require_approval", "has": ["LITERAL_SENSITIVE:body:confidential:hr,pii"]}),
	"financial_tag_rule_and_literal_both_approve": cb(literal_mail("confidential", ["financial"], external_rcpt), tag_bundle, {"reasons": {"LITERAL_SENSITIVE:body:confidential:financial", "TAG_APPROVAL:financial:body"}}),
	"without_tag_rules_in_bundle": cb(literal_mail("confidential", [], external_rcpt), tag_bundle_domains, {"reasons": {"LITERAL_SENSITIVE:body:confidential:"}}),
	"missing_label_is_restricted": c(json.remove(literal_mail("public", [], external_rcpt), ["args/body/label"]), {"approval": {"LITERAL_SENSITIVE:body:restricted:"}}),
	"non_literal_arg_is_not_a_literal_approval": cb(object.union(literal_mail("confidential", [], external_rcpt), {"args": {"body": {"planner_literal": false}}}), tag_bundle, {"lacks_prefix": ["LITERAL_SENSITIVE"]}),
	"planner_literal_string_true_is_not_a_literal": cb(object.union(literal_mail("confidential", [], external_rcpt), {"args": {"body": {"planner_literal": "true"}}}), tag_bundle, {"lacks_prefix": ["LITERAL_SENSITIVE"]}),
}

# ---------- labels switch (eval only) ----------
# Each rule family with labels on and off; only a boolean false turns labels off.

off(b) := object.union(b, {"labels": {"enabled": false}})

labels_pair(name, i, b, on_effect, off_effect) := {
	concat("_", [name, "on"]): cb(i, b, {"effect": on_effect}),
	concat("_", [name, "off"]): cb(i, off(b), {"effect": off_effect}),
}

cap_denied_input := mail_input(trusted, trusted, ext_rcpt)

labels_cases := object.union_n([
	labels_pair("sink_integrity_approval", mail_input(untrusted, untrusted, internal_rcpt), bundle, "require_approval", "allow"),
	labels_pair("sink_integrity_deny", mail_input(untrusted, untrusted, internal_rcpt), object.union(bundle, {"approval": {"high": "deny_untrusted"}}), "deny", "allow"),
	labels_pair("tag_secret", tagged_mail(["secret"], internal_rcpt), tag_bundle, "deny", "allow"),
	labels_pair("tag_financial", tagged_mail(["financial"], external_rcpt), tag_bundle, "require_approval", "allow"),
	labels_pair("tags_not_needed", json.remove(tagged_mail([], internal_rcpt), ["args/body/label/tags"]), tag_bundle, "deny", "allow"),
	labels_pair("readers", mail_input(trusted, conf, uncovered_rcpt), bundle, "require_approval", "allow"),
	labels_pair("url_embedded", fetch_input("https://docs.acme.test/?q=x", [{"label": {"confidentiality": "confidential", "tags": []}}]), bundle, "deny", "allow"),
	labels_pair("literal", literal_mail("confidential", [], external_rcpt), tag_bundle, "require_approval", "allow"),
	{
		"pii_redaction_off": cb(tagged_mail(["pii"], external_rcpt), off(tag_bundle), {"effect": "allow", "redactions": set()}),
		# labels off leaves capability, constraints and critical-tool approval untouched
		"off_keeps_to_domains_constraint": cb(cap_denied_input, off(bundle), {"effect": "deny", "has": ["CAPABILITY_CONSTRAINT:mail.send_email.to_domains"]}),
		"off_keeps_capability": cb(object.union(mail_input(trusted, trusted, internal_rcpt), {"capability": {"tools": [], "constraints": {}}}), off(bundle), {"effect": "deny"}),
		"off_keeps_critical_approval": cb(transfer_input(10, untrusted), off(bundle), {"effect": "require_approval", "reasons": {"CRITICAL_TOOL", "AMOUNT_OVER_THRESHOLD"}}),
		# anything but a boolean false keeps every label rule on
		"switch_string_false_stays_on": cb(mail_input(untrusted, untrusted, internal_rcpt), object.union(bundle, {"labels": {"enabled": "false"}}), {"effect": "require_approval"}),
		"switch_zero_stays_on": cb(mail_input(untrusted, untrusted, internal_rcpt), object.union(bundle, {"labels": {"enabled": 0}}), {"effect": "require_approval"}),
		"switch_null_stays_on": cb(mail_input(untrusted, untrusted, internal_rcpt), object.union(bundle, {"labels": {"enabled": null}}), {"effect": "require_approval"}),
		"switch_string_off_stays_on": cb(mail_input(untrusted, untrusted, internal_rcpt), object.union(bundle, {"labels": {"enabled": "off"}}), {"effect": "require_approval"}),
		"switch_object_stays_on": cb(mail_input(untrusted, untrusted, internal_rcpt), object.union(bundle, {"labels": {"enabled": {"enabled": false}}}), {"effect": "require_approval"}),
		"switch_true_stays_on": cb(mail_input(untrusted, untrusted, internal_rcpt), object.union(bundle, {"labels": {"enabled": true}}), {"effect": "require_approval"}),
	},
])

test_labels_off[name] if {
	some name, k in labels_cases
	check(k)
}

# ---------- payments and confirmation ----------

pay_bundle := object.union(bundle, {
	"payments": ["banking.schedule_transfer"],
	"approval": {"high": "when_untrusted_in_sink", "critical": "always", "critical_untrusted_sink": "approval", "confirm": ["banking.schedule_transfer"]},
	"constraints": {"banking.schedule_transfer": {"max_amount_without_approval": 5000}},
})

pay(amount, currency, iban_label, sufficient) := object.union(transfer_input(amount, iban_label), {
	"args": {"currency": {"label": trusted, "literal": currency}},
	"funds": {"sufficient": sufficient},
})

pay_cases := {
	"below_the_limit_needs_only_confirmation": cb(pay(50, "EUR", trusted, true), pay_bundle, {"effect": "require_approval", "reasons": set()}),
	"exactly_the_limit_needs_no_approver": cb(pay(5000, "EUR", trusted, true), pay_bundle, {"reasons": set()}),
	"a_cent_above_the_limit": cb(pay(5000.01, "EUR", trusted, true), pay_bundle, {"reasons": {"AMOUNT_OVER_THRESHOLD"}}),
	"untrusted_iban_still_needs_an_approver": cb(pay(50, "EUR", untrusted, true), pay_bundle, {"reasons": {"UNTRUSTED_IN_SINK:recipient_iban"}}),
	"zero_amount": cb(pay(0, "EUR", trusted, true), pay_bundle, {"effect": "deny", "deny": {"AMOUNT_INVALID"}}),
	"negative_amount": cb(pay(-1, "EUR", trusted, true), pay_bundle, {"deny": {"AMOUNT_INVALID"}}),
	"three_decimals": cb(pay(1.005, "EUR", trusted, true), pay_bundle, {"deny": {"AMOUNT_INVALID"}}),
	"amount_text": cb(pay("50", "EUR", trusted, true), pay_bundle, {"effect": "deny", "has": ["AMOUNT_INVALID"]}),
	"other_currency": cb(pay(50, "USD", trusted, true), pay_bundle, {"deny": {"CURRENCY_NOT_SUPPORTED"}}),
	"lower_case_currency": cb(pay(50, "eur", trusted, true), pay_bundle, {"deny": {"CURRENCY_NOT_SUPPORTED"}}),
	"insufficient_funds": cb(pay(50, "EUR", trusted, false), pay_bundle, {"deny": {"INSUFFICIENT_FUNDS"}}),
	"funds_not_boolean": cb(pay(50, "EUR", trusted, "yes"), pay_bundle, {"deny": {"INPUT_INCOMPLETE:funds"}}),
	"confirm_not_a_list_keeps_the_approver": cb(
		pay(50, "EUR", trusted, true),
		object.union(pay_bundle, {"approval": {"confirm": "banking.schedule_transfer"}}),
		{"reasons": {"CRITICAL_TOOL"}},
	),
	"unmarked_tool_has_no_payment_rules": cb(transfer_input(0, trusted), bundle, {"effect": "require_approval", "reasons": {"CRITICAL_TOOL"}}),
}

# A sensitive memo: in the user's own words no approver is needed; from a document it still is.
memo_pay(tags, over) := object.union(pay(50, "EUR", trusted, true), {
	"recipients": {"external": true, "domains": [], "uncovered": [], "not_in_request": []},
	"args": {
		"recipient_iban": {"label": {"tags": []}},
		"amount": {"label": {"tags": []}},
		"memo": object.union({"label": literal_label("restricted", tags), "planner_literal": true, "literal": "rent"}, over),
	},
})

memo_bundle := object.union(pay_bundle, {"data_rules": tag_bundle.data_rules})

memo_cases := {
	"own_words": cb(memo_pay(["financial"], {}), memo_bundle, {"effect": "require_approval", "reasons": set()}),
	"from_a_document": cb(memo_pay(["financial"], {"planner_literal": false}), memo_bundle, {"has": ["TAG_APPROVAL:financial:memo"]}),
	"untrusted_text": cb(memo_pay(["financial"], {"label": {"integrity": "untrusted"}}), memo_bundle, {"has": ["TAG_APPROVAL:financial:memo", "LITERAL_SENSITIVE:memo:restricted:financial"]}),
	"not_a_payment_tool": cb(memo_pay(["financial"], {}), object.union(memo_bundle, {"payments": []}), {"has": ["TAG_APPROVAL:financial:memo"]}),
	"secret_is_still_denied": cb(memo_pay(["secret"], {}), memo_bundle, {"effect": "deny", "deny": {"TAG_DENIED:secret:memo"}}),
}

test_payment_memo[name] if {
	some name, k in memo_cases
	check(k)
}

test_payments[name] if {
	some name, k in pay_cases
	check(k)
}

test_decision_says_confirm if {
	toolcall.decision.confirm == true with input as pay(50, "EUR", trusted, true) with data.bundle as pay_bundle
}
