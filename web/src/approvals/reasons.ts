// Why the policy asks for an approval, worded for the approver (policies/rego/toolcall.rego).
// A reason may carry ":detail" after its code; an unknown code is shown as it is.
const REASONS: Record<string, string> = {
  AMOUNT_OVER_THRESHOLD: "The amount is above the limit.",
  CONFIDENTIALITY_EXCEEDS_READERS: "The data would reach someone who may not read it.",
  CRITICAL_TOOL: "This tool is critical and needs an approval.",
  EXTERNAL_RECIPIENT: "A recipient is outside the company.",
  LITERAL_SENSITIVE: "Text written into the call is not public or is marked sensitive.",
  RECIPIENT_NOT_IN_REQUEST: "A recipient was not named in the request.",
  TAG_APPROVAL: "A value carries a tag that needs an approval.",
  UNTRUSTED_IN_SINK: "Untrusted data would be used for an action.",
};

export const reasonText = (reason: string): string | undefined => REASONS[reason.split(":")[0] ?? ""];
