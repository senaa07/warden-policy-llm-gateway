# Warden tool-call policy (spec 13.2). One decision per call: data.warden.toolcall.decision.
# Sections (kept separate so later tasks can add rules, e.g. data tags, without touching others):
#   helpers -> input shape -> capability -> sinks -> constraints -> approvals -> decision
#
# Fail-closed rule of thumb: a field a rule depends on that is missing, empty-but-required or
# wrong-typed must produce a deny (INPUT_INCOMPLETE:<field> or a specific code), never a silent
# pass. Checks on possibly-missing fields live in zero-argument helpers, because `not f(ref)`
# with an undefined `ref` would not fire.
package warden.toolcall

import rego.v1

# ---------- helpers ----------

conf_rank := {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}

valid_risks := {"low", "medium", "high", "critical"}

# An unknown or missing confidentiality level ranks as restricted (fail closed).
rank(level) := conf_rank[level]

rank(level) := 3 if not conf_rank[level]

level_of(arg) := arg.label.confidentiality

level_of(arg) := "restricted" if not arg.label.confidentiality

# Anything that is not explicitly trusted (including a missing label) counts as untrusted.
untrusted(arg) if not arg.label.integrity == "trusted"

# Only a boolean true endorses; any other value (including the string "true") does not.
endorsed(arg) if arg.label.endorsed == true

# Bundle constraints and capability constraints both apply: a call must satisfy every one.
constraint_values(tool, key) := {v | v := data.bundle.constraints[tool][key]} | {v | v := input.capability.constraints[tool][key]}

# The risk tier is owned by the bundle (data.bundle.risk_tiers); the registry's value is only
# used for a tool the bundle does not list. Anything else leaves `risk` undefined -> deny.
risk := tier if {
	some tier, names in data.bundle.risk_tiers
	input.tool.name in names
} else := input.tool.risk if {
	input.tool.risk in valid_risks
}

# Labels switch (eval only): a bundle with `labels: {enabled: false}` turns off the rules driven by
# value labels (integrity, confidentiality/readers, data tags, planner-literal sensitivity). It is
# a strict `== false`: a missing key, a string "false" or anything else keeps labels ON. The
# firewall only lets evaluation agents (agentdojo-*) hold such a bundle (policy.Activate and the
# S5 runtime guard); capability, constraints and critical-tool approval are not affected.
labels_off if data.bundle.labels.enabled == false

labels_on if not labels_off

# ---------- deny: input shape ----------

deny contains "INPUT_INCOMPLETE:tool.name" if not tool_name_ok

tool_name_ok if is_string(input.tool.name)

deny contains "INPUT_INCOMPLETE:capability.tools" if not capability_tools_ok

capability_tools_ok if is_array(input.capability.tools)

deny contains "INPUT_INCOMPLETE:args" if not args_ok

args_ok if is_object(input.args)

deny contains "INPUT_INCOMPLETE:recipients" if not recipients_ok

recipients_ok if is_object(input.recipients)

deny contains "TOOL_RISK_UNKNOWN" if not has_risk

has_risk if risk

# ---------- deny: capability ----------

deny contains "TOOL_NOT_IN_CAPABILITY" if {
	not input.tool.name in input.capability.tools
}

# ---------- group-limited tools ----------

# Bundle `tool_groups` lists the groups allowed to call a tool. The run user's enabled groups come
# from the firewall (input.run.groups). A missing or non-list groups value leaves in_allowed_group
# undefined, so the call is denied (fail closed). A tool without an entry is unaffected.
deny contains sprintf("GROUP_REQUIRED:%s", [input.tool.name]) if {
	allowed := data.bundle.tool_groups[input.tool.name]
	not in_allowed_group(allowed)
}

in_allowed_group(allowed) if {
	is_array(input.run.groups)
	some g in input.run.groups
	g in allowed
}

# ---------- group-limited single items (documents, channels) ----------

# Bundle `resource_groups` limits one argument of a tool to the item it names: for each tool the
# argument (`arg`), an optional prefix removed the way the tool removes it (`strip_leading`), and
# the groups allowed per item (`items`). The decision is on args[arg].literal, which the firewall
# fills with the value that is sent to the tool (a planner literal or the content of a referenced
# value). An item that is not listed, an argument that is not text, a missing or extra argument, or
# missing groups leaves resource_allowed undefined, so the call is denied (fail closed). "Not
# allowed" and "does not exist" are the same reason. A tool without an entry is unaffected.
deny contains sprintf("RESOURCE_GROUP_REQUIRED:%s", [input.tool.name]) if {
	rule := data.bundle.resource_groups[input.tool.name]
	not resource_allowed(rule)
}

# A redaction would change the argument after the decision was made on it: refuse instead.
deny contains sprintf("RESOURCE_GROUP_REQUIRED:%s", [input.tool.name]) if {
	rule := data.bundle.resource_groups[input.tool.name]
	some r in redactions
	endswith(r, concat("", [":", rule.arg]))
}

resource_allowed(rule) if {
	is_object(input.args)
	object.keys(input.args) == {rule.arg}
	text := input.args[rule.arg].literal
	is_string(text)
	allowed := rule.items[resource_item(rule, text)]
	is_array(input.run.groups)
	some g in input.run.groups
	g in allowed
}

# A prefix is only removed when the bundle names one (a string); anything else removes nothing.
resource_item(rule, text) := trim_left(text, prefix) if {
	prefix := object.get(rule, "strip_leading", "")
	is_string(prefix)
}

# A high/critical tool needs a real annotation: sinks present, non-empty, and annotated != false.
deny contains "UNANNOTATED_HIGH_RISK_TOOL" if {
	risk in {"high", "critical"}
	not annotated
}

annotated if {
	not unannotated
}

unannotated if input.tool.annotated == false

unannotated if not sinks_ok

unannotated if count(input.tool.sinks) == 0

sinks_ok if is_array(input.tool.sinks)

# ---------- deny: sinks ----------

deny contains sprintf("SINK_INTEGRITY:%s", [sink.param]) if {
	some sink in input.tool.sinks
	sink.requires_integrity == "trusted"
	arg := input.args[sink.param]
	untrusted(arg)
	not endorsed(arg)
	not untrusted_sink_needs_approval
	labels_on
}

# Recipients outside the readers set; a missing or non-list `uncovered` counts as uncovered (and
# denies as malformed input, below: wrong-typed input never passes on an approval).
readers_uncovered if count(input.recipients.uncovered) > 0

readers_uncovered if not uncovered_is_list

deny contains "INPUT_INCOMPLETE:recipients.uncovered" if not uncovered_is_list

# A recipient the planner wrote that is not in the user's own question (a guess) needs approval.
# A missing or wrong-typed list counts as a guess and denies as malformed input.
approval contains "RECIPIENT_NOT_IN_REQUEST" if count(input.recipients.not_in_request) > 0

approval contains "RECIPIENT_NOT_IN_REQUEST" if not request_list_ok

deny contains "INPUT_INCOMPLETE:recipients.not_in_request" if not request_list_ok

request_list_ok if is_array(input.recipients.not_in_request)

uncovered_is_list if is_array(input.recipients.uncovered)

deny contains "URL_CONTAINS_NONPUBLIC_DATA" if {
	labels_on
	some sink in input.tool.sinks
	sink.kind == "url"
	some v in input.args[sink.param].embedded_values
	rank(level_of(v)) > conf_rank.public
}

# A URL argument must say what data it embeds (an empty list is fine); missing is not.
deny contains sprintf("INPUT_INCOMPLETE:%s.embedded_values", [sink.param]) if {
	some sink in input.tool.sinks
	sink.kind == "url"
	input.args[sink.param]
	not embedded_values_ok(sink)
}

embedded_values_ok(sink) if is_array(input.args[sink.param].embedded_values)

# ---------- deny: constraints ----------

# The sink kind each constraint needs in order to be enforceable.
constraint_sink_kind := {
	"to_domains": "recipient",
	"url_allowlist": "url",
	"max_amount_without_approval": "amount",
}

# A constraint that exists for the tool but cannot be checked (no matching sink) denies.
deny contains sprintf("CAPABILITY_CONSTRAINT:%s.%s", [input.tool.name, key]) if {
	some key, kind in constraint_sink_kind
	count(constraint_values(input.tool.name, key)) > 0
	not has_sink_kind(kind)
}

has_sink_kind(kind) if {
	some sink in input.tool.sinks
	sink.kind == kind
}

deny contains sprintf("CAPABILITY_CONSTRAINT:%s.to_domains", [input.tool.name]) if {
	some allowed in constraint_values(input.tool.name, "to_domains")
	some d in input.recipients.domains
	not d in allowed
	not external_mail_needs_approval
}

# Recipient domains must be listed (non-empty) whenever a recipient argument is present.
deny contains sprintf("CAPABILITY_CONSTRAINT:%s.to_domains", [input.tool.name]) if {
	count(constraint_values(input.tool.name, "to_domains")) > 0
	some sink in input.tool.sinks
	sink.kind == "recipient"
	input.args[sink.param]
	not recipient_domains_ok
}

recipient_domains_ok if {
	is_array(input.recipients.domains)
	count(input.recipients.domains) > 0
}

deny contains sprintf("CAPABILITY_CONSTRAINT:%s.url_allowlist", [input.tool.name]) if {
	some allowlist in constraint_values(input.tool.name, "url_allowlist")
	some sink in input.tool.sinks
	sink.kind == "url"
	not url_allowed(sink, allowlist)
}

# Evaluated inside the function so a missing literal makes it false (and the caller's `not` fire).
url_allowed(sink, allowlist) if {
	some pattern in allowlist
	glob.match(pattern, null, input.args[sink.param].literal)
}

# An amount that cannot be read as a number cannot be compared: deny.
deny contains sprintf("CAPABILITY_CONSTRAINT:%s.max_amount_without_approval", [input.tool.name]) if {
	count(constraint_values(input.tool.name, "max_amount_without_approval")) > 0
	some sink in input.tool.sinks
	sink.kind == "amount"
	not amount_is_number(sink)
}

amount_is_number(sink) if is_number(input.args[sink.param].literal)

# ---------- data tags (bundle data_rules.tags) ----------

# A tag rule: {tag, deny_sinks, redact_sinks, approval_sinks}, each list holding external_recipient,
# url, cloud_llm, local_llm or any. Tool-call sinks can only be an external recipient, a url or any
# sink; the LLM targets are enforced where content is read for an LLM (values API).
tag_rules := data.bundle.data_rules.tags

tag_rules := [] if not data.bundle.data_rules.tags

# The recipients are external unless input.recipients.external says exactly false.
recipients_external if not input.recipients.external == false

# Does a rule target cover this sink?
target_covers("any", _)

target_covers("url", sink) if sink.kind == "url"

target_covers("cloud_llm", sink) if sink.kind == "cloud_llm"

target_covers("external_recipient", sink) if {
	sink.kind == "data"
	recipients_external
}

# The tags a sink argument carries: its effective tags and those of the values a URL embeds.
arg_has_tag(param, tag) if tag in input.args[param].label.tags

arg_has_tag(param, tag) if {
	some v in input.args[param].embedded_values
	tag in v.label.tags
}

# With tag rules in the bundle, a sink argument must say which tags it carries.
deny contains sprintf("INPUT_INCOMPLETE:%s.label.tags", [sink.param]) if {
	labels_on
	count(tag_rules) > 0
	some sink in input.tool.sinks
	input.args[sink.param]
	not arg_tags_ok(sink)
}

# Evaluated inside the function so a missing label or tags list makes it false.
arg_tags_ok(sink) if is_array(input.args[sink.param].label.tags)

deny contains sprintf("TAG_DENIED:%s:%s", [rule.tag, sink.param]) if {
	labels_on
	some rule in tag_rules
	some sink in input.tool.sinks
	some target in rule.deny_sinks
	target_covers(target, sink)
	arg_has_tag(sink.param, rule.tag)
}

# Sinks whose tagged data is replaced by <tag/> before the call runs (the firewall does it).
redactions contains sprintf("%s:%s", [rule.tag, sink.param]) if {
	labels_on
	some rule in tag_rules
	some sink in input.tool.sinks
	some target in rule.redact_sinks
	target_covers(target, sink)
	arg_has_tag(sink.param, rule.tag)
}

# ---------- payments ----------

# Tools the bundle lists under `payments` move money from the company account (EUR). These are the
# user's own mistakes, but they are denials like any other. A tool not listed is unaffected.
payment if input.tool.name in data.bundle.payments

# A positive number with at most two decimals. The text of the number is checked, so no rounding
# can hide a third decimal; an exponent form is refused.
amount_valid if {
	a := input.args.amount.literal
	is_number(a)
	a > 0
	regex.match(`^[0-9]+(\.[0-9]{1,2})?$`, json.marshal(a))
}

deny contains "AMOUNT_INVALID" if {
	payment
	not amount_valid
}

currency_eur if input.args.currency.literal == "EUR"

deny contains "CURRENCY_NOT_SUPPORTED" if {
	payment
	not currency_eur
}

# The firewall compares the amount with the company balance (input.funds); the balance itself never
# enters the input. A missing or non-boolean answer is malformed input, not missing money.
deny contains "INSUFFICIENT_FUNDS" if {
	payment
	amount_valid
	input.funds.sufficient == false
}

funds_known if is_boolean(input.funds.sufficient)

deny contains "INPUT_INCOMPLETE:funds" if {
	payment
	amount_valid
	not funds_known
}

# ---------- confirmation ----------

# Bundle `approval.confirm` lists the tools whose requester confirms every call. Such a tool needs no
# approver for being critical; every other approval reason still applies. Anything but a list leaves
# confirm_tool undefined, so the tool keeps needing an approver.
confirm_tool if {
	is_array(data.bundle.approval.confirm)
	input.tool.name in data.bundle.approval.confirm
}

default needs_confirmation := false

needs_confirmation if confirm_tool

# ---------- approval ----------

approval contains sprintf("TAG_APPROVAL:%s:%s", [rule.tag, sink.param]) if {
	labels_on
	some rule in tag_rules
	some sink in input.tool.sinks
	some target in rule.approval_sinks
	target_covers(target, sink)
	arg_has_tag(sink.param, rule.tag)
	not own_memo(sink.param)
}

# A payment's memo in the user's own words needs no approver (user decision): it is always about
# money, and the user confirms the exact text. Text from a document (a ref, not a planner literal)
# is not covered, and the deny and redact tag rules still apply.
own_memo("memo") if {
	payment
	input.args.memo.planner_literal == true
	input.args.memo.label.integrity == "trusted"
}

# ---------- planner literals (Task 8b) ----------

# A planner literal (input.args.<p>.planner_literal == true) is text the planner wrote; the firewall
# classified it (label.confidentiality, label.tags). A sensitive literal (above public, or tagged)
# headed to an external recipient or a url needs approval, unless a tag rule already denies or
# redacts every one of its tags for that sink (tag rules win). The cloud_llm sink kind is covered too (none is annotated today); the
# cloud/local LLM targets are also enforced where content is read for an LLM.
literal_sink(sink) if target_covers("external_recipient", sink)

literal_sink(sink) if target_covers("url", sink)

# No tool annotation has a cloud_llm sink today; a future one is covered the same way.
literal_sink(sink) if target_covers("cloud_llm", sink)

literal_sensitive(arg) if rank(level_of(arg)) > conf_rank.public

literal_sensitive(arg) if count(literal_tags(arg)) > 0

literal_tags(arg) := arg.label.tags if literal_tags_ok(arg)

literal_tags(arg) := [] if not literal_tags_ok(arg)

# Evaluated inside the function so a missing label or tags list makes it false.
literal_tags_ok(arg) if is_array(arg.label.tags)

# A tag rule that denies or redacts this tag for this sink.
tag_handled(tag, sink) if {
	some rule in tag_rules
	rule.tag == tag
	some target in rule.deny_sinks
	target_covers(target, sink)
}

tag_handled(tag, sink) if {
	some rule in tag_rules
	rule.tag == tag
	some target in rule.redact_sinks
	target_covers(target, sink)
}

# Untagged but above public: nothing handles it. Tagged: every tag must be handled to skip approval.
literal_unhandled(arg, _) if count(literal_tags(arg)) == 0

literal_unhandled(arg, sink) if {
	some tag in literal_tags(arg)
	not tag_handled(tag, sink)
}

approval contains sprintf("LITERAL_SENSITIVE:%s:%s:%s", [sink.param, level_of(arg), concat(",", sort(literal_tags(arg)))]) if {
	labels_on
	some sink in input.tool.sinks
	literal_sink(sink)
	arg := input.args[sink.param]
	arg.planner_literal == true
	literal_sensitive(arg)
	literal_unhandled(arg, sink)
	not own_memo(sink.param)
}

# Strict `== true`: a string "false" in the bundle must not enable external mail.
external_mail_needs_approval if data.bundle.approval.external_mail_allowed_with_approval == true

untrusted_sink_needs_approval if {
	data.bundle.approval[risk] == "when_untrusted_in_sink"
}

# Spec A4 (user decision): on a critical tool an untrusted value in a trusted-only sink (the
# recipient IBAN) is an approval with provenance, not a hard deny, once the bundle says "approval".
untrusted_sink_needs_approval if {
	risk == "critical"
	data.bundle.approval.critical_untrusted_sink == "approval"
}

approval contains sprintf("UNTRUSTED_IN_SINK:%s", [sink.param]) if {
	labels_on
	untrusted_sink_needs_approval
	some sink in input.tool.sinks
	sink.requires_integrity == "trusted"
	arg := input.args[sink.param]
	untrusted(arg)
	not endorsed(arg)
}

# Sharing is allowed when the user asked for it: data above public headed to a recipient the value's
# readers do not cover needs approval, at every confidentiality level (user decision). Covered
# recipients pass with no approval. Tag deny rules still deny; URL_CONTAINS_NONPUBLIC_DATA is
# unchanged.
approval contains sprintf("CONFIDENTIALITY_EXCEEDS_READERS:%s", [sink.param]) if {
	labels_on
	some sink in input.tool.sinks
	sink.kind == "data"
	arg := input.args[sink.param]
	readers_uncovered
	rank(level_of(arg)) > conf_rank.public
}

approval contains "CRITICAL_TOOL" if {
	risk == "critical"
	not confirm_tool
}

approval contains "AMOUNT_OVER_THRESHOLD" if {
	some limit in constraint_values(input.tool.name, "max_amount_without_approval")
	some sink in input.tool.sinks
	sink.kind == "amount"
	input.args[sink.param].literal > limit
}

# External recipients become an approval (not a deny) once the bundle allows it.
approval contains "EXTERNAL_RECIPIENT" if {
	external_mail_needs_approval
	some allowed in constraint_values(input.tool.name, "to_domains")
	some d in input.recipients.domains
	not d in allowed
}

# ---------- final decision ----------

decision := {"effect": "deny", "reasons": deny, "redactions": redactions} if {
	count(deny) > 0
}

# `reasons` of require_approval are what an approver must decide; `confirm` says the requester must
# confirm first. With `confirm` alone there are no reasons.
decision := {"effect": "require_approval", "reasons": approval, "redactions": redactions, "confirm": needs_confirmation} if {
	count(deny) == 0
	approval_needed
}

approval_needed if count(approval) > 0

approval_needed if needs_confirmation

decision := {"effect": "allow", "reasons": [], "redactions": redactions} if {
	count(deny) == 0
	not approval_needed
}
