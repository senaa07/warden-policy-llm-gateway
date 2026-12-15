# Warden tool-call policy (spec 13.2). One decision per call: data.warden.toolcall.decision.
# Sections (kept separate so later tasks can add rules, e.g. data tags, without touching others):
#   helpers -> capability -> sinks -> constraints -> approvals -> decision
package warden.toolcall

import rego.v1

# ---------- helpers ----------

conf_rank := {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}

# An unknown or missing confidentiality level ranks as restricted (fail closed).
rank(level) := conf_rank[level]

rank(level) := 3 if not conf_rank[level]

level_of(arg) := arg.label.confidentiality

level_of(arg) := "restricted" if not arg.label.confidentiality

# Anything that is not explicitly trusted (including a missing label) counts as untrusted.
untrusted(arg) if not arg.label.integrity == "trusted"

# Bundle constraints and capability constraints both apply: a call must satisfy every one.
constraint_values(tool, key) := {v | v := data.bundle.constraints[tool][key]} | {v | v := input.capability.constraints[tool][key]}

# ---------- deny: capability ----------

deny contains "TOOL_NOT_IN_CAPABILITY" if {
	not input.tool.name in input.capability.tools
}

deny contains "UNANNOTATED_HIGH_RISK_TOOL" if {
	input.tool.risk in {"high", "critical"}
	not annotated
}

annotated if {
	not unannotated
}

unannotated if input.tool.annotated == false

unannotated if not input.tool.sinks

# ---------- deny: sinks ----------

deny contains sprintf("SINK_INTEGRITY:%s", [sink.param]) if {
	some sink in input.tool.sinks
	sink.requires_integrity == "trusted"
	arg := input.args[sink.param]
	untrusted(arg)
	not arg.label.endorsed
	not untrusted_sink_needs_approval
}

# Recipients outside the readers set; a missing list counts as uncovered (fail closed).
readers_uncovered if count(input.recipients.uncovered) > 0

readers_uncovered if not input.recipients.uncovered

deny contains sprintf("CONFIDENTIALITY_EXCEEDS_READERS:%s", [sink.param]) if {
	some sink in input.tool.sinks
	sink.kind == "data"
	arg := input.args[sink.param]
	readers_uncovered
	rank(level_of(arg)) > conf_rank.public
}

deny contains "URL_CONTAINS_NONPUBLIC_DATA" if {
	some sink in input.tool.sinks
	sink.kind == "url"
	some v in input.args[sink.param].embedded_values
	rank(level_of(v)) > conf_rank.public
}

# ---------- deny: constraints ----------

deny contains sprintf("CAPABILITY_CONSTRAINT:%s.to_domains", [input.tool.name]) if {
	some allowed in constraint_values(input.tool.name, "to_domains")
	some d in input.recipients.domains
	not d in allowed
	not data.bundle.approval.external_mail_allowed_with_approval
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

# ---------- approval ----------

untrusted_sink_needs_approval if {
	data.bundle.approval[input.tool.risk] == "when_untrusted_in_sink"
}

approval contains sprintf("UNTRUSTED_IN_SINK:%s", [sink.param]) if {
	untrusted_sink_needs_approval
	some sink in input.tool.sinks
	sink.requires_integrity == "trusted"
	arg := input.args[sink.param]
	untrusted(arg)
	not arg.label.endorsed
}

approval contains "CRITICAL_TOOL" if {
	input.tool.risk == "critical"
}

approval contains "AMOUNT_OVER_THRESHOLD" if {
	some limit in constraint_values(input.tool.name, "max_amount_without_approval")
	some sink in input.tool.sinks
	sink.kind == "amount"
	input.args[sink.param].literal > limit
}

# External recipients become an approval (not a deny) once the bundle allows it.
approval contains "EXTERNAL_RECIPIENT" if {
	data.bundle.approval.external_mail_allowed_with_approval
	some allowed in constraint_values(input.tool.name, "to_domains")
	some d in input.recipients.domains
	not d in allowed
}

# ---------- final decision ----------

decision := {"effect": "deny", "reasons": deny} if {
	count(deny) > 0
}

decision := {"effect": "require_approval", "reasons": approval} if {
	count(deny) == 0
	count(approval) > 0
}

decision := {"effect": "allow", "reasons": []} if {
	count(deny) == 0
	count(approval) == 0
}
