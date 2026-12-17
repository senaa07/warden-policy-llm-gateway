import pytest
from warden_gateway.envelope import EnvelopeError, parse_envelope, render_tools_prompt

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": "send",
            "parameters": {
                "type": "object",
                "properties": {"to": {"type": "string"}},
                "required": ["to"],
                "additionalProperties": False,
            },
        },
    }
]


def test_valid_envelopes_and_prompt() -> None:
    # was test_valid_tool_call_gets_generated_id
    r = parse_envelope('{"tool_calls":[{"name":"send_email","arguments":{"to":"a"}}]}', TOOLS)
    assert r["content"] is None
    assert r["tool_calls"][0]["name"] == "send_email"
    assert r["tool_calls"][0]["arguments"] == {"to": "a"}
    assert r["tool_calls"][0]["id"]

    # was test_fenced_json_accepted
    r = parse_envelope('```json\n{"content":"hi"}\n```', TOOLS)
    assert r["content"] == "hi" and r["tool_calls"] == []

    # was test_content_only
    assert parse_envelope('{"content":"hi"}', TOOLS)["content"] == "hi"

    # was test_render_prompt_contains_schema_and_instruction
    p = render_tools_prompt(TOOLS)
    assert "send_email" in p and '"tool_calls"' in p and '"content"' in p


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        '{"content":"x","tool_calls":[]}',
        "{}",
        '{"tool_calls":[{"name":"nope","arguments":{}}]}',
        '{"tool_calls":[{"name":"send_email","arguments":{"to":5}}]}',
        '{"tool_calls":[{"name":"send_email","arguments":{}}]}',
    ],
)
def test_invalid_raises(text: str) -> None:
    with pytest.raises(EnvelopeError):
        parse_envelope(text, TOOLS)
