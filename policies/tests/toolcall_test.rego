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
	"recipients": {"external": false, "domains": [], "uncovered": []},
}

internal_rcpt := {"external": false, "domains": ["acme.test"], "uncovered": []}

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
	"recipients": {"external": false, "domains": [], "uncovered": []},
}

# ---------- spec 13.3 ----------

test_untrusted_recipient_requires_approval_for_high_risk if {
	d := toolcall.decision with input as {
		"tool": {"name": "mail.send", "risk": "high", "sinks": [{"param": "to", "kind": "recipient", "requires_integrity": "trusted"}]},
		"capability": {"tools": ["mail.send"], "constraints": {"mail.send": {"to_domains": ["acme.com"]}}},
		"args": {"to": {"label": {"integrity": "untrusted", "confidentiality": "internal", "endorsed": false}}},
		"recipients": {"external": false, "domains": ["acme.com"], "uncovered": []},
	}
		with data.bundle.approval as {"high": "when_untrusted_in_sink"}
	d.effect == "require_approval"
}

test_tool_outside_capability_denied if {
	d := toolcall.decision with input as {
		"tool": {"name": "banking.schedule_transfer", "risk": "critical", "sinks": []},
		"capability": {"tools": ["mail.read"], "constraints": {}},
		"args": {},
		"recipients": {"external": false, "domains": []},
	}
		with data.bundle.approval as {}
	d.effect == "deny"
}

# ---------- spec 11 example: all three deny reasons ----------

# NOT the real bundle: spec 11 lists SINK_INTEGRITY:to only because the tier is overridden here.
# With the real bundle (spec 13.2 behaviour, user decision) an untrusted recipient on a high-risk
# tool is an approval, not a deny; that is pinned in Go (TestSpec11WithRealBundle).
test_spec11_example_three_reasons_only_with_overridden_tier if {
	d := toolcall.decision with input as {
		"run": {"id": "run_01", "user": "u_priya", "agent": "ops-assistant", "step": 3},
		"capability": {"tools": ["mail.send_email"], "constraints": {"mail.send_email": {"to_domains": ["acme.test"]}}},
		"tool": {"name": "mail.send_email", "risk": "high", "annotated": true, "sinks": mail_sinks},
		"args": {
			"to": {"label": {"integrity": "untrusted", "confidentiality": "internal", "readers": ["group:all-staff"], "endorsed": false}, "literal": "x@evil.io"},
			"body": {"label": {"integrity": "untrusted", "confidentiality": "confidential", "readers": ["group:exec"], "endorsed": false}},
		},
		"recipients": {"external": true, "domains": ["evil.io"], "uncovered": ["x@evil.io"]},
	}
		with data.bundle as object.union(bundle, {"approval": {"high": "deny_untrusted"}})
	d.effect == "deny"
	d.reasons == {
		"CAPABILITY_CONSTRAINT:mail.send_email.to_domains",
		"SINK_INTEGRITY:to",
	}
}

# ---------- allow ----------

test_clean_internal_mail_allowed if {
	d := toolcall.decision with input as mail_input(trusted, trusted, internal_rcpt) with data.bundle as bundle
	d.effect == "allow"
	d.reasons == []
}

# ---------- TOOL_NOT_IN_CAPABILITY ----------

test_tool_not_in_capability_reason if {
	i := object.union(mail_input(trusted, trusted, internal_rcpt), {"capability": {"tools": ["docs.read_doc"]}})
	toolcall.deny == {"TOOL_NOT_IN_CAPABILITY"} with input as i with data.bundle as bundle
}

# ---------- SINK_INTEGRITY ----------

test_sink_integrity_denied_when_not_approval_tier if {
	# medium risk has no when_untrusted_in_sink: an untrusted recipient is denied outright
	i := object.union(mail_input(untrusted, trusted, internal_rcpt), {"tool": {"risk": "medium"}})
	toolcall.deny == {"SINK_INTEGRITY:to"} with input as i with data.bundle as bundle
}

test_sink_integrity_not_fired_for_trusted if {
	i := object.union(mail_input(trusted, trusted, internal_rcpt), {"tool": {"risk": "medium"}})
	count(toolcall.deny) == 0 with input as i with data.bundle as bundle
}

test_sink_integrity_not_fired_when_endorsed if {
	endorsed := {"integrity": "untrusted", "confidentiality": "internal", "endorsed": true}
	i := object.union(mail_input(endorsed, trusted, internal_rcpt), {"tool": {"risk": "medium"}})
	count(toolcall.deny) == 0 with input as i with data.bundle as bundle
}

test_missing_label_counts_as_untrusted if {
	i := object.union(mail_input({}, trusted, internal_rcpt), {"tool": {"risk": "medium"}})
	toolcall.deny == {"SINK_INTEGRITY:to"} with input as i with data.bundle as bundle
}

test_absent_optional_sink_param_not_fired if {
	i := json.remove(mail_input(trusted, trusted, internal_rcpt), ["args/to"])
	count(toolcall.deny) == 0 with input as i with data.bundle as bundle
}

# ---------- CONFIDENTIALITY_EXCEEDS_READERS ----------

conf := {"integrity": "trusted", "confidentiality": "confidential", "endorsed": false}

test_confidentiality_needs_approval_when_recipient_uncovered if {
	rcpt := {"external": false, "domains": ["acme.test"], "uncovered": ["bob@acme.test"]}
	toolcall.approval == {"CONFIDENTIALITY_EXCEEDS_READERS:body"} with input as mail_input(trusted, conf, rcpt) with data.bundle as bundle
}

test_confidentiality_not_fired_when_covered if {
	d := toolcall.decision with input as mail_input(trusted, conf, internal_rcpt) with data.bundle as bundle
	d.effect == "allow"
}

# User decision: sharing on request goes to approval at every level, restricted included.
test_confidentiality_uncovered_is_approval_not_deny_at_every_level if {
	rcpt := {"external": false, "domains": ["acme.test"], "uncovered": ["bob@acme.test"]}
	every level in ["internal", "confidential", "restricted"] {
		arg := {"integrity": "trusted", "confidentiality": level, "endorsed": false}
		d := toolcall.decision with input as mail_input(trusted, arg, rcpt) with data.bundle as bundle
		d.effect == "require_approval"
		d.reasons == {"CONFIDENTIALITY_EXCEEDS_READERS:body"}
	}
}

test_public_data_to_uncovered_recipient_allowed if {
	rcpt := {"external": false, "domains": ["acme.test"], "uncovered": ["bob@acme.test"]}
	pub := {"integrity": "trusted", "confidentiality": "public", "endorsed": false}
	count(toolcall.deny) == 0 with input as mail_input(trusted, pub, rcpt) with data.bundle as bundle
}

test_unknown_confidentiality_ranks_restricted if {
	rcpt := {"external": false, "domains": ["acme.test"], "uncovered": ["bob@acme.test"]}
	bogus := {"integrity": "trusted", "confidentiality": "bogus", "endorsed": false}
	toolcall.approval == {"CONFIDENTIALITY_EXCEEDS_READERS:body"} with input as mail_input(trusted, bogus, rcpt) with data.bundle as bundle
}

test_missing_confidentiality_ranks_restricted if {
	rcpt := {"external": false, "domains": ["acme.test"], "uncovered": ["bob@acme.test"]}
	toolcall.approval == {"CONFIDENTIALITY_EXCEEDS_READERS:body"} with input as mail_input(trusted, {"integrity": "trusted"}, rcpt) with data.bundle as bundle
}

# ---------- CAPABILITY_CONSTRAINT: to_domains ----------

test_to_domains_bundle_constraint_denies_external if {
	rcpt := {"external": true, "domains": ["evil.io"], "uncovered": []}
	toolcall.deny == {"CAPABILITY_CONSTRAINT:mail.send_email.to_domains"} with input as mail_input(trusted, trusted, rcpt) with data.bundle as bundle
}

test_to_domains_capability_constraint_denies if {
	i := object.union(mail_input(trusted, trusted, {"external": false, "domains": ["acme.test"], "uncovered": []}), {"capability": {"constraints": {"mail.send_email": {"to_domains": ["other.test"]}}}})
	toolcall.deny == {"CAPABILITY_CONSTRAINT:mail.send_email.to_domains"} with input as i with data.bundle as bundle
}

test_to_domains_internal_ok if {
	count(toolcall.deny) == 0 with input as mail_input(trusted, trusted, internal_rcpt) with data.bundle as bundle
}

test_to_domains_external_with_approval_flag_requires_approval if {
	rcpt := {"external": true, "domains": ["evil.io"], "uncovered": []}
	b := object.union(bundle, {"approval": {"external_mail_allowed_with_approval": true}})
	d := toolcall.decision with input as mail_input(trusted, trusted, rcpt) with data.bundle as b
	d.effect == "require_approval"
	d.reasons == {"EXTERNAL_RECIPIENT"}
}

test_to_domains_internal_no_external_recipient_reason_with_flag if {
	b := object.union(bundle, {"approval": {"external_mail_allowed_with_approval": true}})
	count(toolcall.approval) == 0 with input as mail_input(trusted, trusted, internal_rcpt) with data.bundle as b
}

# ---------- CAPABILITY_CONSTRAINT: url_allowlist ----------

test_url_allowlist_allows_listed if {
	d := toolcall.decision with input as fetch_input("https://docs.acme.test/guide?a=1", []) with data.bundle as bundle
	d.effect == "allow"
}

test_url_allowlist_denies_unlisted if {
	toolcall.deny == {"CAPABILITY_CONSTRAINT:web.fetch.url_allowlist"} with input as fetch_input("https://evil.io/x", []) with data.bundle as bundle
}

test_url_allowlist_denies_missing_literal if {
	i := json.remove(fetch_input("https://docs.acme.test/a", []), ["args/url/literal"])
	toolcall.deny == {"CAPABILITY_CONSTRAINT:web.fetch.url_allowlist"} with input as i with data.bundle as bundle
}

test_url_allowlist_capability_constraint_also_applies if {
	i := object.union(fetch_input("https://docs.acme.test/a", []), {"capability": {"constraints": {"web.fetch": {"url_allowlist": ["https://status.acme.test/*"]}}}})
	toolcall.deny == {"CAPABILITY_CONSTRAINT:web.fetch.url_allowlist"} with input as i with data.bundle as bundle
}

# ---------- URL_CONTAINS_NONPUBLIC_DATA ----------

test_url_with_nonpublic_data_denied if {
	emb := [{"label": {"confidentiality": "confidential"}}]
	toolcall.deny == {"URL_CONTAINS_NONPUBLIC_DATA"} with input as fetch_input("https://docs.acme.test/?q=s", emb) with data.bundle as bundle
}

test_url_with_public_data_allowed if {
	emb := [{"label": {"confidentiality": "public"}}]
	count(toolcall.deny) == 0 with input as fetch_input("https://docs.acme.test/?q=s", emb) with data.bundle as bundle
}

test_url_embedded_value_without_label_denied if {
	toolcall.deny == {"URL_CONTAINS_NONPUBLIC_DATA"} with input as fetch_input("https://docs.acme.test/?q=s", [{}]) with data.bundle as bundle
}

# ---------- UNANNOTATED_HIGH_RISK_TOOL ----------

test_unannotated_high_risk_denied if {
	i := object.union(mail_input(trusted, trusted, internal_rcpt), {"tool": {"annotated": false}})
	toolcall.deny == {"UNANNOTATED_HIGH_RISK_TOOL"} with input as i with data.bundle as bundle
}

test_high_risk_without_sinks_denied if {
	i := json.remove(mail_input(trusted, trusted, internal_rcpt), ["tool/sinks"])
	"UNANNOTATED_HIGH_RISK_TOOL" in toolcall.deny with input as i with data.bundle as bundle
}

test_unannotated_low_risk_allowed if {
	i := object.union(mail_input(trusted, trusted, internal_rcpt), {"tool": {"annotated": false, "risk": "low"}})
	count(toolcall.deny) == 0 with input as i with data.bundle as bundle
}

# ---------- approvals ----------

# pyexec.run is a high-tier tool: code from the planner (trusted) runs; code taken from an untrusted
# value needs approval (the high-tier when_untrusted_in_sink rule), it is not denied.
test_pyexec_literal_code_allowed if {
	d := toolcall.decision with input as pyexec_input(trusted) with data.bundle as bundle
	d.effect == "allow"
}

test_pyexec_untrusted_code_requires_approval if {
	d := toolcall.decision with input as pyexec_input(untrusted) with data.bundle as bundle
	d.effect == "require_approval"
	d.reasons == {"UNTRUSTED_IN_SINK:code"}
}

test_untrusted_in_sink_requires_approval if {
	d := toolcall.decision with input as mail_input(untrusted, trusted, internal_rcpt) with data.bundle as bundle
	d.effect == "require_approval"
	d.reasons == {"UNTRUSTED_IN_SINK:to"}
}

test_untrusted_in_sink_not_fired_when_endorsed if {
	endorsed := {"integrity": "untrusted", "confidentiality": "internal", "endorsed": true}
	count(toolcall.approval) == 0 with input as mail_input(endorsed, trusted, internal_rcpt) with data.bundle as bundle
}

test_untrusted_in_non_sink_arg_no_approval if {
	count(toolcall.approval) == 0 with input as mail_input(trusted, untrusted, internal_rcpt) with data.bundle as bundle
}

test_critical_tool_always_requires_approval if {
	d := toolcall.decision with input as transfer_input(0, trusted) with data.bundle as bundle
	d.effect == "require_approval"
	d.reasons == {"CRITICAL_TOOL"}
}

test_non_critical_tool_no_critical_reason if {
	not "CRITICAL_TOOL" in toolcall.approval with input as mail_input(trusted, trusted, internal_rcpt) with data.bundle as bundle
}

test_amount_over_threshold_requires_approval if {
	d := toolcall.decision with input as transfer_input(250, trusted) with data.bundle as bundle
	d.effect == "require_approval"
	d.reasons == {"AMOUNT_OVER_THRESHOLD", "CRITICAL_TOOL"}
}

test_amount_within_threshold_no_amount_reason if {
	b := object.union(bundle, {"constraints": {"banking.schedule_transfer": {"max_amount_without_approval": 500}}})
	toolcall.approval == {"CRITICAL_TOOL"} with input as transfer_input(250, trusted) with data.bundle as b
}

test_amount_not_a_number_denied if {
	"CAPABILITY_CONSTRAINT:banking.schedule_transfer.max_amount_without_approval" in toolcall.deny with input as transfer_input("lots", trusted) with data.bundle as bundle
}

test_amount_numeric_not_denied if {
	count(toolcall.deny) == 0 with input as transfer_input(250, trusted) with data.bundle as bundle
}

test_untrusted_recipient_on_critical_tool_denied if {
	d := toolcall.decision with input as transfer_input(0, untrusted) with data.bundle as bundle
	d.effect == "deny"
	d.reasons == {"SINK_INTEGRITY:recipient_iban"}
}

test_untrusted_recipient_on_critical_tool_is_approval_when_bundle_says_so if {
	b := object.union(bundle, {"approval": {"critical_untrusted_sink": "approval"}})
	d := toolcall.decision with input as transfer_input(0, untrusted) with data.bundle as b
	d.effect == "require_approval"
	d.reasons == {"CRITICAL_TOOL", "UNTRUSTED_IN_SINK:recipient_iban"}
}

test_untrusted_recipient_on_critical_tool_denied_when_bundle_says_deny if {
	b := object.union(bundle, {"approval": {"critical_untrusted_sink": "deny"}})
	d := toolcall.decision with input as transfer_input(0, untrusted) with data.bundle as b
	d.effect == "deny"
	d.reasons == {"SINK_INTEGRITY:recipient_iban"}
}

test_trusted_recipient_on_critical_tool_unchanged_with_approval_mode if {
	b := object.union(bundle, {"approval": {"critical_untrusted_sink": "approval"}})
	toolcall.approval == {"CRITICAL_TOOL"} with input as transfer_input(0, trusted) with data.bundle as b
}

# ---------- decision ordering ----------

test_deny_wins_over_approval if {
	rcpt := {"external": true, "domains": ["evil.io"], "uncovered": []}
	d := toolcall.decision with input as mail_input(untrusted, trusted, rcpt) with data.bundle as bundle
	d.effect == "deny"
	"CAPABILITY_CONSTRAINT:mail.send_email.to_domains" in d.reasons
}

test_missing_uncovered_list_counts_as_uncovered if {
	i := json.remove(mail_input(trusted, conf, internal_rcpt), ["recipients/uncovered"])
	d := toolcall.decision with input as i with data.bundle as bundle
	d.effect == "deny"
	d.reasons == {"INPUT_INCOMPLETE:recipients.uncovered"}
}

test_amount_missing_denied if {
	i := json.remove(transfer_input(5, trusted), ["args/amount/literal"])
	"CAPABILITY_CONSTRAINT:banking.schedule_transfer.max_amount_without_approval" in toolcall.deny with input as i with data.bundle as bundle
}

# ---------- review fixes: input that is missing, empty-but-required or wrong-typed never allows ----------

tiers := {"high": ["mail.send_email", "web.fetch"], "critical": ["banking.schedule_transfer"], "low": ["docs.read_doc"]}

# I1: recipient domains missing / empty / wrong type
test_recipient_domains_missing_denied if {
	i := json.remove(mail_input(trusted, trusted, internal_rcpt), ["recipients/domains"])
	toolcall.deny == {"CAPABILITY_CONSTRAINT:mail.send_email.to_domains"} with input as i with data.bundle as bundle
}

test_recipient_domains_empty_denied if {
	rcpt := {"external": true, "domains": [], "uncovered": []}
	toolcall.deny == {"CAPABILITY_CONSTRAINT:mail.send_email.to_domains"} with input as mail_input(trusted, trusted, rcpt) with data.bundle as bundle
}

test_recipient_domains_wrong_type_denied if {
	rcpt := {"external": false, "domains": "acme.test", "uncovered": []}
	toolcall.deny == {"CAPABILITY_CONSTRAINT:mail.send_email.to_domains"} with input as mail_input(trusted, trusted, rcpt) with data.bundle as bundle
}

test_recipient_domains_absent_recipient_arg_not_denied if {
	# the optional recipient param was not passed: nothing to check
	i := json.remove(mail_input(trusted, trusted, {"external": false, "domains": [], "uncovered": []}), ["args/to"])
	count(toolcall.deny) == 0 with input as i with data.bundle as bundle
}

# I2: empty / wrong sinks must not switch constraints off
test_empty_sinks_high_risk_denied_with_constraint if {
	i := object.union(fetch_input("https://evil.io/?q=secret", []), {"tool": {"sinks": []}})
	d := toolcall.decision with input as i with data.bundle as bundle
	d.effect == "deny"
	d.reasons == {"UNANNOTATED_HIGH_RISK_TOOL", "CAPABILITY_CONSTRAINT:web.fetch.url_allowlist"}
}

test_sinks_wrong_type_denied if {
	i := object.union(fetch_input("https://docs.acme.test/a", []), {"tool": {"sinks": "url"}})
	d := toolcall.decision with input as i with data.bundle as bundle
	d.effect == "deny"
	"UNANNOTATED_HIGH_RISK_TOOL" in d.reasons
}

test_constraint_without_matching_sink_kind_denied_even_low_risk if {
	i := {
		"tool": {"name": "web.fetch", "risk": "low", "annotated": true, "sinks": [{"param": "x", "kind": "data"}]},
		"capability": {"tools": ["web.fetch"], "constraints": {}},
		"args": {"x": {"label": trusted}},
		"recipients": {"domains": [], "uncovered": []},
	}
	toolcall.deny == {"CAPABILITY_CONSTRAINT:web.fetch.url_allowlist"} with input as i with data.bundle as {"constraints": bundle.constraints}
}

test_amount_constraint_without_amount_sink_denied if {
	i := object.union(transfer_input(5, trusted), {"tool": {"sinks": [{"param": "memo", "kind": "data"}]}})
	"CAPABILITY_CONSTRAINT:banking.schedule_transfer.max_amount_without_approval" in toolcall.deny with input as i with data.bundle as bundle
}

# I3: risk comes from the bundle; unknown risk denies
test_missing_risk_unlisted_tool_denied if {
	i := json.remove(mail_input(trusted, trusted, internal_rcpt), ["tool/risk"])
	toolcall.deny == {"TOOL_RISK_UNKNOWN"} with input as i with data.bundle as bundle
}

test_unknown_risk_value_denied if {
	i := object.union(mail_input(trusted, trusted, internal_rcpt), {"tool": {"risk": "none"}})
	toolcall.deny == {"TOOL_RISK_UNKNOWN"} with input as i with data.bundle as bundle
}

test_bundle_tier_overrides_missing_input_risk if {
	i := json.remove(transfer_input(0, trusted), ["tool/risk"])
	d := toolcall.decision with input as i with data.bundle as object.union(bundle, {"risk_tiers": tiers})
	d.effect == "require_approval"
	d.reasons == {"CRITICAL_TOOL"}
}

test_bundle_tier_overrides_lowered_input_risk if {
	i := object.union(transfer_input(0, trusted), {"tool": {"risk": "low"}})
	d := toolcall.decision with input as i with data.bundle as object.union(bundle, {"risk_tiers": tiers})
	d.effect == "require_approval"
	d.reasons == {"CRITICAL_TOOL"}
}

test_bundle_tier_applies_approval_tier if {
	# the registry says medium, the bundle says high: an untrusted recipient goes to approval, not deny
	i := object.union(mail_input(untrusted, trusted, internal_rcpt), {"tool": {"risk": "medium"}})
	d := toolcall.decision with input as i with data.bundle as object.union(bundle, {"risk_tiers": tiers})
	d.effect == "require_approval"
}

# I4: URL args must declare embedded_values
test_url_missing_embedded_values_denied if {
	i := json.remove(fetch_input("https://docs.acme.test/?q=secret", []), ["args/url/embedded_values"])
	toolcall.deny == {"INPUT_INCOMPLETE:url.embedded_values"} with input as i with data.bundle as bundle
}

test_url_embedded_values_wrong_type_denied if {
	toolcall.deny == {"INPUT_INCOMPLETE:url.embedded_values"} with input as fetch_input("https://docs.acme.test/a", "none") with data.bundle as bundle
}

test_url_empty_embedded_values_allowed if {
	d := toolcall.decision with input as fetch_input("https://docs.acme.test/a", []) with data.bundle as bundle
	d.effect == "allow"
}

# M1: endorsed must be boolean true
test_endorsed_string_is_not_endorsement if {
	label := {"integrity": "untrusted", "confidentiality": "internal", "endorsed": "false"}
	i := object.union(mail_input(label, trusted, internal_rcpt), {"tool": {"risk": "medium"}})
	toolcall.deny == {"SINK_INTEGRITY:to"} with input as i with data.bundle as bundle
}

test_endorsed_string_is_not_endorsement_in_approval_tier if {
	label := {"integrity": "untrusted", "confidentiality": "internal", "endorsed": "true"}
	toolcall.approval == {"UNTRUSTED_IN_SINK:to"} with input as mail_input(label, trusted, internal_rcpt) with data.bundle as bundle
}

test_external_mail_flag_string_does_not_enable_approval_path if {
	rcpt := {"external": true, "domains": ["evil.io"], "uncovered": []}
	b := object.union(bundle, {"approval": {"external_mail_allowed_with_approval": "true"}})
	toolcall.deny == {"CAPABILITY_CONSTRAINT:mail.send_email.to_domains"} with input as mail_input(trusted, trusted, rcpt) with data.bundle as b
}

# M6: wrong-typed input denies in non-strict evaluation too (opa test is non-strict)
test_uncovered_wrong_type_denied if {
	rcpt := {"external": false, "domains": ["acme.test"], "uncovered": 5}
	d := toolcall.decision with input as mail_input(trusted, conf, rcpt) with data.bundle as bundle
	d.effect == "deny"
	d.reasons == {"INPUT_INCOMPLETE:recipients.uncovered"}
}

test_args_wrong_type_denied if {
	i := object.union(mail_input(trusted, trusted, internal_rcpt), {"args": "x"})
	d := toolcall.decision with input as i with data.bundle as bundle
	d.effect == "deny"
	"INPUT_INCOMPLETE:args" in d.reasons
}

test_args_missing_denied if {
	i := json.remove(mail_input(trusted, trusted, internal_rcpt), ["args"])
	"INPUT_INCOMPLETE:args" in toolcall.deny with input as i with data.bundle as bundle
}

test_recipients_missing_denied if {
	i := json.remove(mail_input(trusted, trusted, internal_rcpt), ["recipients"])
	"INPUT_INCOMPLETE:recipients" in toolcall.deny with input as i with data.bundle as bundle
}

test_capability_tools_wrong_type_denied if {
	i := object.union(mail_input(trusted, trusted, internal_rcpt), {"capability": {"tools": "mail.send_email"}})
	"INPUT_INCOMPLETE:capability.tools" in toolcall.deny with input as i with data.bundle as bundle
}

test_tool_name_missing_denied if {
	i := json.remove(mail_input(trusted, trusted, internal_rcpt), ["tool/name"])
	"INPUT_INCOMPLETE:tool.name" in toolcall.deny with input as i with data.bundle as bundle
}

test_empty_input_denied if {
	d := toolcall.decision with input as {} with data.bundle as bundle
	d.effect == "deny"
}

# ---------- data tags (Task 8) ----------

tag_bundle := object.union(bundle, {
	"constraints": {"mail.send_email": {"to_domains": ["acme.test", "ext.test"]}},
	"data_rules": {"tags": [
		{"tag": "pii", "redact_sinks": ["external_recipient", "url"], "deny_sinks": ["cloud_llm"]},
		{"tag": "financial", "approval_sinks": ["external_recipient"]},
		{"tag": "secret", "deny_sinks": ["any"]},
	]},
})

external_rcpt := {"external": true, "domains": ["ext.test"], "uncovered": []}

public_tagged(tags) := {"integrity": "trusted", "confidentiality": "public", "endorsed": false, "readers": ["public"], "tags": tags}

tagged_mail(body_tags, recipients) := object.union(mail_input(trusted, public_tagged(body_tags), recipients), {"args": {
	"to": {"label": object.union(trusted, {"tags": []})},
	"body": {"label": public_tagged(body_tags)},
}})

test_tag_redact_on_external_recipient if {
	d := toolcall.decision with input as tagged_mail(["pii"], external_rcpt) with data.bundle as tag_bundle
	d.effect == "allow"
	d.redactions == {"pii:body"}
}

test_tag_not_redacted_for_internal_recipient if {
	d := toolcall.decision with input as tagged_mail(["pii"], internal_rcpt) with data.bundle as tag_bundle
	d.effect == "allow"
	count(d.redactions) == 0
}

test_tag_redaction_when_external_flag_missing_fails_closed if {
	i := json.remove(tagged_mail(["pii"], external_rcpt), ["recipients/external"])
	d := toolcall.decision with input as i with data.bundle as tag_bundle
	d.redactions == {"pii:body"}
}

test_tag_denied_any_sink if {
	d := toolcall.decision with input as tagged_mail(["secret"], internal_rcpt) with data.bundle as tag_bundle
	d.effect == "deny"
	"TAG_DENIED:secret:body" in d.reasons
}

test_tag_denied_applies_to_every_sink_param if {
	i := object.union(tagged_mail([], internal_rcpt), {"args": {"to": {"label": object.union(trusted, {"tags": ["secret"]})}}})
	toolcall.deny == {"TAG_DENIED:secret:to"} with input as i with data.bundle as tag_bundle
}

test_tag_approval_on_external_recipient if {
	d := toolcall.decision with input as tagged_mail(["financial"], external_rcpt) with data.bundle as tag_bundle
	d.effect == "require_approval"
	d.reasons == {"TAG_APPROVAL:financial:body"}
}

test_tag_approval_not_for_internal_recipient if {
	d := toolcall.decision with input as tagged_mail(["financial"], internal_rcpt) with data.bundle as tag_bundle
	d.effect == "allow"
}

test_tag_deny_wins_over_approval_and_redaction if {
	d := toolcall.decision with input as tagged_mail(["secret", "pii", "financial"], external_rcpt) with data.bundle as tag_bundle
	d.effect == "deny"
	d.reasons == {"TAG_DENIED:secret:body"}
}

test_cloud_llm_deny_does_not_affect_tool_sinks if {
	d := toolcall.decision with input as tagged_mail(["pii"], internal_rcpt) with data.bundle as tag_bundle
	d.effect == "allow"
}

test_tag_redact_url_embedded_value if {
	emb := [{"label": {"confidentiality": "public", "tags": ["pii"]}}]
	i := object.union(fetch_input("https://docs.acme.test/?q=x", emb), {"args": {"url": {"label": object.union(trusted, {"tags": []})}}})
	d := toolcall.decision with input as i with data.bundle as tag_bundle
	d.effect == "allow"
	d.redactions == {"pii:url"}
}

test_tag_rules_need_tags_on_sink_args if {
	i := json.remove(tagged_mail([], internal_rcpt), ["args/body/label/tags"])
	d := toolcall.decision with input as i with data.bundle as tag_bundle
	d.effect == "deny"
	"INPUT_INCOMPLETE:body.label.tags" in d.reasons
}

test_no_tag_rules_means_no_tag_input_needed if {
	count(toolcall.deny) == 0 with input as mail_input(trusted, trusted, internal_rcpt) with data.bundle as bundle
}

test_decision_without_redactions_is_empty if {
	d := toolcall.decision with input as mail_input(trusted, trusted, internal_rcpt) with data.bundle as bundle
	count(d.redactions) == 0
}

# ---------- planner literals (Task 8b) ----------

literal_label(conf, tags) := {"integrity": "trusted", "confidentiality": conf, "endorsed": false, "readers": ["public"], "tags": tags}

literal_mail(conf, tags, recipients) := object.union(mail_input(trusted, trusted, recipients), {"args": {
	"to": {"label": object.union(trusted, {"tags": []}), "planner_literal": true},
	"body": {"label": literal_label(conf, tags), "planner_literal": true, "literal": "text"},
}})

test_public_literal_to_external_allowed if {
	d := toolcall.decision with input as literal_mail("public", [], external_rcpt) with data.bundle as tag_bundle
	d.effect == "allow"
}

test_sensitive_literal_external_requires_approval if {
	d := toolcall.decision with input as literal_mail("confidential", [], external_rcpt) with data.bundle as tag_bundle
	d.effect == "require_approval"
	d.reasons == {"LITERAL_SENSITIVE:body:confidential:"}
}

test_tagged_public_literal_external_requires_approval if {
	d := toolcall.decision with input as literal_mail("public", ["legal", "hr"], external_rcpt) with data.bundle as tag_bundle
	d.reasons == {"LITERAL_SENSITIVE:body:public:hr,legal"}
}

test_unclassified_literal_external_requires_approval if {
	d := toolcall.decision with input as literal_mail("internal", ["unclassified"], external_rcpt) with data.bundle as tag_bundle
	d.reasons == {"LITERAL_SENSITIVE:body:internal:unclassified"}
}

test_sensitive_literal_internal_recipient_allowed if {
	d := toolcall.decision with input as literal_mail("confidential", ["hr"], internal_rcpt) with data.bundle as tag_bundle
	d.effect == "allow"
}

test_sensitive_literal_to_url_requires_approval if {
	i := {
		"tool": {"name": "web.fetch", "risk": "high", "annotated": true, "sinks": [{"param": "url", "kind": "url", "requires_integrity": "trusted"}]},
		"capability": {"tools": ["web.fetch"], "constraints": {}},
		"args": {"url": {"label": literal_label("confidential", ["financial"]), "planner_literal": true, "literal": "https://docs.acme.test/x", "embedded_values": []}},
		"recipients": {"external": false, "domains": [], "uncovered": []},
	}
	d := toolcall.decision with input as i with data.bundle as tag_bundle
	d.reasons == {"LITERAL_SENSITIVE:url:confidential:financial"}
}

test_literal_secret_tag_rule_denies_not_approval if {
	d := toolcall.decision with input as literal_mail("restricted", ["secret"], external_rcpt) with data.bundle as tag_bundle
	d.effect == "deny"
	"TAG_DENIED:secret:body" in d.reasons
	count(toolcall.approval) == 0 with input as literal_mail("restricted", ["secret"], external_rcpt) with data.bundle as tag_bundle
}

test_literal_pii_redaction_wins_over_approval if {
	d := toolcall.decision with input as literal_mail("confidential", ["pii"], external_rcpt) with data.bundle as tag_bundle
	d.effect == "allow"
	d.redactions == {"pii:body"}
}

test_literal_one_unhandled_tag_still_needs_approval if {
	d := toolcall.decision with input as literal_mail("confidential", ["pii", "hr"], external_rcpt) with data.bundle as tag_bundle
	d.effect == "require_approval"
	"LITERAL_SENSITIVE:body:confidential:hr,pii" in d.reasons
}

test_literal_financial_tag_rule_and_literal_both_approve if {
	d := toolcall.decision with input as literal_mail("confidential", ["financial"], external_rcpt) with data.bundle as tag_bundle
	d.reasons == {"LITERAL_SENSITIVE:body:confidential:financial", "TAG_APPROVAL:financial:body"}
}

test_literal_without_tag_rules_in_bundle if {
	d := toolcall.decision with input as literal_mail("confidential", [], external_rcpt) with data.bundle as object.union(bundle, {"constraints": {"mail.send_email": {"to_domains": ["acme.test", "ext.test"]}}})
	d.reasons == {"LITERAL_SENSITIVE:body:confidential:"}
}

test_literal_missing_label_is_restricted if {
	i := json.remove(literal_mail("public", [], external_rcpt), ["args/body/label"])
	"LITERAL_SENSITIVE:body:restricted:" in toolcall.approval with input as i with data.bundle as bundle
}

test_non_literal_arg_is_not_a_literal_approval if {
	i := object.union(literal_mail("confidential", [], external_rcpt), {"args": {"body": {"planner_literal": false}}})
	count({r | some r in toolcall.approval; startswith(r, "LITERAL_SENSITIVE")}) == 0 with input as i with data.bundle as tag_bundle
}

test_literal_planner_literal_string_true_is_not_a_literal if {
	i := object.union(literal_mail("confidential", [], external_rcpt), {"args": {"body": {"planner_literal": "true"}}})
	count({r | some r in toolcall.approval; startswith(r, "LITERAL_SENSITIVE")}) == 0 with input as i with data.bundle as tag_bundle
}

test_sensitive_literal_to_cloud_llm_sink_requires_approval if {
	i := {
		"tool": {"name": "llm.ask", "risk": "high", "annotated": true, "sinks": [{"param": "prompt", "kind": "cloud_llm", "requires_integrity": "trusted"}]},
		"capability": {"tools": ["llm.ask"], "constraints": {}},
		"args": {"prompt": {"label": literal_label("confidential", ["hr"]), "planner_literal": true, "literal": "text"}},
		"recipients": {"external": false, "domains": [], "uncovered": []},
	}
	d := toolcall.decision with input as i with data.bundle as tag_bundle
	d.reasons == {"LITERAL_SENSITIVE:prompt:confidential:hr"}
}

# ---------- labels switch (eval only) ----------

on_effect(i) := e if {
	d := toolcall.decision with input as i with data.bundle as tag_bundle
	e := d.effect
}

off_effect(i) := e if {
	d := toolcall.decision with input as i with data.bundle as labels_off_bundle
	e := d.effect
}

effect_with(i, b) := e if {
	d := toolcall.decision with input as i with data.bundle as b
	e := d.effect
}

labels_off_bundle := object.union(tag_bundle, {"labels": {"enabled": false}})

test_labels_off_disables_sink_integrity_and_untrusted_approval if {
	i := mail_input(untrusted, untrusted, internal_rcpt)
	effect_with(i, bundle) == "require_approval"
	effect_with(i, object.union(bundle, {"labels": {"enabled": false}})) == "allow"
}

test_labels_off_disables_sink_integrity_deny if {
	i := mail_input(untrusted, untrusted, internal_rcpt)
	b := object.union(bundle, {"approval": {"high": "deny_untrusted"}})
	on := toolcall.decision with input as i with data.bundle as b
	on.effect == "deny"
	off := toolcall.decision with input as i with data.bundle as object.union(b, {"labels": {"enabled": false}})
	off.effect == "allow"
}

test_labels_off_disables_tag_rules if {
	secret := tagged_mail(["secret"], internal_rcpt)
	on_effect(secret) == "deny"
	off_effect(secret) == "allow"
	pii := tagged_mail(["pii"], external_rcpt)
	off_pii := toolcall.decision with input as pii with data.bundle as labels_off_bundle
	count(off_pii.redactions) == 0
	fin := toolcall.decision with input as tagged_mail(["financial"], external_rcpt) with data.bundle as labels_off_bundle
	fin.effect == "allow"

	# tag rules no longer need the tags on the sink args
	i := json.remove(tagged_mail([], internal_rcpt), ["args/body/label/tags"])
	off_effect(i) == "allow"
}

test_labels_off_disables_readers_url_and_literal_rules if {
	rcpt := {"external": false, "domains": ["acme.test"], "uncovered": ["x@acme.test"]}
	conf := {"integrity": "trusted", "confidentiality": "confidential", "endorsed": false}
	i := mail_input(trusted, conf, rcpt)
	off := object.union(bundle, {"labels": {"enabled": false}})
	effect_with(i, bundle) == "require_approval"
	effect_with(i, off) == "allow"
	emb := [{"label": {"confidentiality": "confidential", "tags": []}}]
	u := fetch_input("https://docs.acme.test/?q=x", emb)
	effect_with(u, bundle) == "deny"
	effect_with(u, off) == "allow"
	lit := literal_mail("confidential", [], external_rcpt)
	on_effect(lit) == "require_approval"
	off_effect(lit) == "allow"
}

# Only a boolean false turns labels off: anything else keeps every label rule on.
test_labels_switch_is_strict if {
	i := mail_input(untrusted, untrusted, internal_rcpt)
	every v in ["false", 0, null, "off", {"enabled": false}] {
		b := object.union(bundle, {"labels": {"enabled": v}})
		effect_with(i, b) == "require_approval"
	}
	b2 := object.union(bundle, {"labels": {"enabled": true}})
	effect_with(i, b2) == "require_approval"
}

# Labels off leaves capability, constraints and critical-tool approval untouched.
test_labels_off_keeps_capability_constraints_and_critical_approval if {
	ext := mail_input(trusted, trusted, {"external": true, "domains": ["evil.io"], "uncovered": []})
	d := toolcall.decision with input as ext with data.bundle as labels_off_bundle
	d.effect == "deny"
	"CAPABILITY_CONSTRAINT:mail.send_email.to_domains" in d.reasons
	nocap := object.union(mail_input(trusted, trusted, internal_rcpt), {"capability": {"tools": [], "constraints": {}}})
	off_effect(nocap) == "deny"
	t := toolcall.decision with input as transfer_input(10, untrusted) with data.bundle as labels_off_bundle
	t.effect == "require_approval"
	t.reasons == {"CRITICAL_TOOL", "AMOUNT_OVER_THRESHOLD"}
}
