import copy
from typing import Any

from warden_api.plan.validate import Catalog, CatalogTool, ValidationError, validate

SEARCH = CatalogTool(
    "mail.search",
    "search mail",
    {
        "type": "object",
        "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
        "required": ["query"],
        "additionalProperties": False,
    },
    "low",
)
SEND = CatalogTool(
    "mail.send",
    "send mail",
    {
        "type": "object",
        "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
        "required": ["to"],
        "additionalProperties": False,
    },
    "high",
)
CATALOG = Catalog({t.name: t for t in (SEARCH, SEND)})
CAP = {"mail.search", "mail.send"}

EMAIL_OBJ = {
    "type": "object",
    "properties": {"email": {"type": "string"}},
    "required": ["email"],
}
ENUM = {"enum": ["open", "closed"]}


def search(out: str = "inbox", sid: str = "s1", query: Any = "x") -> dict[str, Any]:
    return {
        "id": sid,
        "op": "call",
        "tool": "mail.search",
        "args": {"query": {"literal": query}},
        "out": out,
    }


def extract(
    src: str = "$inbox", out: str = "e", sid: str = "s2", schema: Any = None
) -> dict[str, Any]:
    return {
        "id": sid,
        "op": "extract",
        "from": [src],
        "schema": schema or EMAIL_OBJ,
        "instruction": "get it",
        "out": out,
    }


def plan(*steps: dict[str, Any]) -> dict[str, Any]:
    return {"steps": list(steps)}


def check(p: dict[str, Any], **kw: Any) -> list[ValidationError]:
    return validate(p, CATALOG, kw.pop("cap", CAP), **kw)


def codes(p: dict[str, Any], **kw: Any) -> list[str]:
    return [e.code for e in check(p, **kw)]


def at(p: dict[str, Any], **kw: Any) -> list[tuple[str, str]]:
    return [(e.code, e.path) for e in check(p, **kw)]


def answer(*parts: dict[str, Any], sid: str = "s3") -> dict[str, Any]:
    return {"id": sid, "op": "answer", "parts": list(parts)}


def loop(
    max_: int, body: list[dict[str, Any]], over: str = "$inbox", var: str = "it", sid: str = "s2"
) -> dict[str, Any]:
    return {"id": sid, "op": "for_each", "over": over, "as": var, "body": body, "max": max_}


def test_valid_plans() -> None:
    # test_valid_call_extract_answer
    p = plan(search(), extract(), answer({"literal": "to: "}, {"ref": "$e", "field": "email"}))
    assert check(p) == []

    # test_valid_call_with_ref_and_field_args
    send = {
        "id": "s3",
        "op": "call",
        "tool": "mail.send",
        "args": {"to": {"ref": "$e", "field": "email"}, "body": {"ref": "$inbox"}},
        "out": "sent",
    }
    assert check(plan(search(), extract(), send)) == []

    # test_valid_for_each_and_loop_var
    body = {
        "id": "b1",
        "op": "call",
        "tool": "mail.send",
        "args": {"to": {"ref": "$it", "field": "email"}},
        "out": "r",
    }
    p = plan(
        search(),
        extract(schema={"type": "array", "items": EMAIL_OBJ}, out="items"),
        loop(5, [body], over="$items", sid="s3"),
    )
    assert check(p) == []

    # test_valid_if_enum
    sw = {
        "id": "s3",
        "op": "if_enum",
        "value": "$status",
        "cases": {
            "open": [search(out="a", sid="c1")],
            "closed": [answer({"literal": "done: "}, {"ref": "$status"}, sid="c2")],
        },
    }
    assert check(plan(search(), extract(schema=ENUM, out="status"), sw)) == []


def test_a_plan_that_reads_must_answer_with_a_ref() -> None:
    lit = answer({"literal": "You get 15 vacation days."})
    assert at(plan(search(), lit)) == [("ANSWER_WITHOUT_REF", "/steps")]  # an invented fact
    assert codes(plan(search(), answer({"ref": "$inbox"}))) == []
    # after a pure action a literal confirmation is normal (also after a read before it)
    send = {**search(out="sent", sid="s2"), "tool": "mail.send", "args": {"to": {"literal": "a"}}}
    assert codes(plan(search(), send, answer({"literal": "Sent."}))) == []
    assert codes(plan(answer({"literal": "Which city do you mean?"}))) == []  # no call at all


def test_schema_and_name_errors() -> None:
    # test_schema_errors
    bad_plans: list[dict[str, Any]] = [
        {"steps": [{"id": "s1", "op": "shell", "cmd": "x"}]},  # unknown op
        {"steps": [{**search(), "extra": 1}]},  # unknown field
        {"steps": []},
        {"steps": [search()], "extra": 1},
        {"steps": [{**search(), "args": {"query": {"literal": 1, "ref": "$x"}}}]},  # two forms
        {"steps": [{**search(), "args": {"query": {"ref": "x"}}}]},  # ref without $
        {"steps": [{**search(), "args": {"query": {"ref": "$x", "field": ""}}}]},  # empty field
        {"steps": [{**search(), "args": {"query": {"field": "f"}}}]},
        {"steps": [loop(21, [search()])]},  # max over the bound
        {"steps": [{"id": "s", "op": "answer", "parts": []}]},
    ]
    for bad in bad_plans:
        errs = check(bad)
        assert errs and {e.code for e in errs} == {"SCHEMA"}, bad

    # test_non_dict_plan_is_schema_error
    assert [e.code for e in validate([], CATALOG, CAP)] == ["SCHEMA"]  # type: ignore[arg-type]

    # test_duplicate_step_id_is_schema
    assert at(plan(search(), search(out="b"))) == [("SCHEMA", "/steps/1/id")]

    # test_out_name_must_not_start_with_digit
    assert codes(plan(search(out="1a"))) == ["SCHEMA"]

    # test_names_reject_whitespace_and_trailing_newline
    for name in ["a\n", "a b", "a\t", "", "a\x00"]:
        assert {e.code for e in check(plan(search(out=name)))} == {"SCHEMA"}, repr(name)
        assert {e.code for e in check(plan(search(sid=name)))} == {"SCHEMA"}, repr(name)

    # test_ref_and_loop_var_reject_trailing_newline
    assert codes(plan(search(), answer({"ref": "$inbox\n"}))) == ["SCHEMA"]
    assert codes(plan(search(), loop(2, [search(out="x", sid="b")], var="v\n"))) == ["SCHEMA"]
    assert codes(plan(search(), extract(src="$inbox\n"))) == ["SCHEMA"]

    # test_arg_names_field_and_labels_are_constrained
    bad_arg = {**search(), "args": {"q\n": {"literal": "x"}}}
    assert codes(plan(bad_arg)) == ["SCHEMA"]
    assert codes(plan(search(), answer({"ref": "$inbox", "field": "a b"}))) == ["SCHEMA"]
    sw = {"id": "s9", "op": "if_enum", "value": "$v", "cases": {"a b": []}}
    assert codes(plan(search(), sw)) == ["SCHEMA"]


def test_tool_and_arg_errors() -> None:
    # test_unknown_tool
    assert at(plan({**search(), "tool": "mail.nuke"})) == [("UNKNOWN_TOOL", "/steps/0/tool")]

    # test_tool_not_in_capability
    assert at(plan(search()), cap={"mail.send"}) == [("TOOL_NOT_IN_CAPABILITY", "/steps/0/tool")]

    # test_args_invalid_literal_type
    assert at(plan(search(query=5))) == [("ARGS_INVALID", "/steps/0/args/query/literal")]

    # test_args_invalid_missing_required_and_unknown_arg
    errs = check(plan({**search(), "args": {"limit": {"literal": 3}, "zzz": {"literal": 1}}}))
    assert {e.code for e in errs} == {"ARGS_INVALID"}
    assert {e.path for e in errs} == {"/steps/0/args"}

    # test_ref_for_required_arg_is_not_missing
    p = plan(
        search(),
        {**search(out="b", sid="s2"), "args": {"query": {"ref": "$inbox"}}},
        answer({"ref": "$b"}),
    )
    assert check(p) == []

    # test_ref_to_forbidden_arg_name
    args = {"query": {"literal": "q"}, "zz": {"ref": "$inbox"}}
    p = plan(search(), {**search(out="b", sid="s2"), "args": args})
    assert at(p) == [("ARGS_INVALID", "/steps/1/args/zz")]


def test_field_rules() -> None:
    # test_field_must_exist_in_extract_object_schema
    p = plan(search(), extract(), answer({"ref": "$e", "field": "phone"}))
    assert at(p) == [("ARGS_INVALID", "/steps/2/parts/0/field")]

    # test_field_on_non_object_extract_rejected_but_call_result_accepted
    p = plan(
        search(),
        extract(schema={"type": "string"}),
        answer({"ref": "$e", "field": "x"}, {"ref": "$inbox", "field": "x"}),
    )
    assert at(p) == [("ARGS_INVALID", "/steps/2/parts/0/field")]

    # test_field_requires_declared_properties
    for schema in ({"enum": ["a"]}, {"type": "object"}):
        p = plan(search(), extract(schema=schema), answer({"ref": "$e", "field": "x"}))
        assert codes(p) == (["SCHEMA", "ARGS_INVALID"] if "type" in schema else ["ARGS_INVALID"])

    # test_scalar_argument_needs_a_field_of_an_object_or_array_extract
    def sq(ref: dict[str, Any], schema: Any) -> dict[str, Any]:
        s2 = {**search(out="b", sid="s4"), "args": {"query": ref}}
        return plan(search(), extract(schema=schema), s2, answer({"ref": "$b"}))

    assert at(sq({"ref": "$e"}, EMAIL_OBJ)) == [("ARGS_INVALID", "/steps/2/args/query/ref")]
    assert codes(sq({"ref": "$e"}, {"type": "array", "items": {"type": "string"}})) == [
        "ARGS_INVALID"
    ]
    assert check(sq({"ref": "$e", "field": "email"}, EMAIL_OBJ)) == []
    assert check(sq({"ref": "$e"}, {"type": "string"})) == []
    assert check(sq({"ref": "$inbox"}, {"type": "string"})) == []  # a call result: unknown shape

    # test_no_step_after_the_answer
    p = plan(search(), answer({"ref": "$inbox"}, sid="s2"), search(out="b", sid="s3"))
    assert at(p) == [("STEP_AFTER_ANSWER", "/steps/2")]
    assert (
        check(plan(search(), answer({"ref": "$inbox"}, sid="s2"), answer({"ref": "$inbox"}))) == []
    )


def test_literal_that_looks_like_ref_is_data() -> None:
    # data, not a ref: no REF_UNDEFINED; fails only because the tool schema wants a string
    assert codes(plan(search(query={"ref": "$nope"}))) == ["ARGS_INVALID"]
    assert check(plan(answer({"literal": {"ref": "$nope"}}))) == []


def test_ref_scope() -> None:
    # test_ref_undefined_and_use_before_definition
    assert codes(plan(extract())) == ["REF_UNDEFINED"]
    assert codes(plan(extract(src="$inbox"), search())) == ["REF_UNDEFINED"]

    # test_loop_variable_scope
    lp = loop(3, [answer({"ref": "$it"}, sid="b1")])
    assert check(plan(search(), lp)) == []
    assert at(plan(search(), lp, answer({"ref": "$it"}))) == [
        ("REF_UNDEFINED", "/steps/2/parts/0/ref")
    ]

    # test_body_out_not_visible_after_loop
    lp = loop(2, [search(out="inner", sid="b1")])
    assert codes(plan(search(), lp, answer({"ref": "$inner"}))) == ["REF_UNDEFINED"]

    # test_duplicate_out
    assert at(plan(search(), search(sid="s2"))) == [("DUPLICATE_OUT", "/steps/1/out")]

    # test_duplicate_out_loop_var_and_nested
    lp = loop(2, [search(out="x", sid="b1")], var="inbox")
    assert codes(plan(search(), lp)) == ["DUPLICATE_OUT"]
    lp2 = loop(2, [search(out="inbox", sid="b1")])
    assert codes(plan(search(), lp2)) == ["DUPLICATE_OUT"]


def test_if_enum_rules() -> None:
    # test_if_enum_not_enum
    for kind in ["non-enum-extract", "call-result"]:
        first = (
            search(out="status")
            if kind == "call-result"
            else extract(out="status", schema={"type": "string"})
        )
        pre = [first] if kind == "call-result" else [search(), first]
        sw = {"id": "s9", "op": "if_enum", "value": "$status", "cases": {"a": []}}
        assert codes(plan(*pre, sw)) == ["IF_ENUM_NOT_ENUM"]

    # test_if_enum_undefined_value
    sw = {"id": "s9", "op": "if_enum", "value": "$nope", "cases": {"a": []}}
    assert codes(plan(sw)) == ["REF_UNDEFINED"]

    # test_if_enum_cases_must_match_enum_exactly
    bad_cases: list[dict[str, Any]] = [
        {"Open": [], "closed": []},  # wrong case
        {"open": [], "closed": [], "extra": []},  # label not in the enum
        {"open": []},  # enum value without a case
    ]
    for cases in bad_cases:
        assert at(sw_plan(cases)) == [("IF_ENUM_CASES", "/steps/2/cases")], cases

    # test_if_enum_non_string_enum_is_unsatisfiable
    assert codes(sw_plan({"1": []}, enum=[1])) == ["IF_ENUM_CASES"]

    # test_if_enum_cases_message_does_not_echo_labels
    errs = check(sw_plan({"Secretlabel": [], "closed": []}))
    assert errs and all("Secretlabel" not in e.message + e.path for e in errs)


def test_bounds() -> None:
    # test_nested_for_each_20x2_too_many_steps
    inner = loop(2, [search(out="r", sid="b1")], var="j", sid="l2")
    outer = loop(20, [inner], var="i", sid="l1")
    p = plan(search(), outer, answer({"ref": "$inbox"}, sid="s9"))
    assert at(p) == [("TOO_MANY_STEPS", "/steps")]
    assert codes(p, max_steps=1000) == []

    # test_step_budget_boundary_and_if_enum_counts_worst_case
    end = answer({"ref": "$inbox"}, sid="s8")  # costs 1
    assert codes(plan(search(), loop(18, [search(out="r", sid="b1")]), end)) == []  # 1 + 18 + 1
    assert codes(plan(search(), loop(19, [search(out="r", sid="b1")]), end)) == ["TOO_MANY_STEPS"]
    cases = {"open": [search(out="a", sid="c1"), search(out="b", sid="c2")], "closed": []}
    sw = {"id": "s9", "op": "if_enum", "value": "$status", "cases": cases}
    p = plan(search(), extract(out="status", schema=ENUM), sw, end)
    assert codes(p, max_steps=5) == []
    assert codes(p, max_steps=4) == ["TOO_MANY_STEPS"]

    # test_depth_limit_is_explicit_and_deterministic
    def nest(depth: int) -> dict[str, Any]:
        step = answer({"ref": "$inbox"}, sid="leaf")
        for k in range(depth - 1):
            step = loop(2, [step], var=f"v{k}", sid=f"l{k}")
        return plan(search(), step)

    ok = nest(8)  # search is depth 1; the nested chain reaches depth 8
    assert codes(ok, max_steps=10**9) == []
    errs = check(nest(9), max_steps=10**9)
    assert [e.code for e in errs] == ["SCHEMA"] and "depth" in errs[0].message

    # test_total_node_and_list_size_bounds
    many = [search(out=f"o{i}", sid=f"s{i}") for i in range(201)]
    errs = check(plan(*many), max_steps=10**9)
    assert [e.code for e in errs] == ["SCHEMA"]
    assert {e.code for e in check(plan(*many[:51]), max_steps=10**9)} == {"SCHEMA"}

    # test_error_list_is_capped
    bad = [{"id": f"s{i}", "op": "nope"} for i in range(50)]
    assert 0 < len(check(plan(*bad))) <= 50

    # test_for_each_over_must_be_array_like_when_knowable
    body = [answer({"ref": "$inbox"}, sid="b1")]
    arr = plan(
        search(), extract(schema={"type": "array"}, out="xs"), loop(2, body, over="$xs", sid="s3")
    )
    assert check(arr) == []
    obj = plan(search(), extract(), loop(2, body, over="$e", sid="s3"))
    assert at(obj) == [("ARGS_INVALID", "/steps/2/over")]
    assert check(plan(search(), loop(2, body))) == []  # a call output is accepted


def test_extract_schema_and_pinned_schema_errors() -> None:
    # test_invalid_or_remote_extract_schema_rejected
    remote = extract(schema={"$ref": "http://evil.example/s.json"})
    assert codes(plan(search(), remote)) == ["SCHEMA"]
    assert codes(plan(search(), extract(schema={"type": 5}))) == ["SCHEMA"]

    # test_malformed_pinned_input_schema_is_an_error_not_a_raise
    bad = CatalogTool(
        "mail.bad", "d", {"type": "object", "properties": {"q": {"pattern": "("}}}, "low"
    )
    cat = Catalog({"mail.bad": bad})
    p = plan({**search(), "tool": "mail.bad", "args": {"q": {"literal": "x"}}})
    errs = validate(p, cat, {"mail.bad"})
    assert [(e.code, e.path) for e in errs] == [("ARGS_INVALID", "/steps/0/tool")]


def test_messages_never_echo_literals_and_plan_not_mutated() -> None:
    # test_messages_never_echo_literals
    secret = "TOPSECRET-user-text"
    errs = check(plan(search(query=[secret]), answer({"literal": secret, "x": 1})))
    errs += check(plan(search(query=[secret])))
    assert errs
    assert all(secret not in e.message and secret not in e.path for e in errs)

    # test_does_not_mutate_plan_and_deep_nesting_fails_closed
    p = plan(search())
    before = copy.deepcopy(p)
    check(p)
    assert p == before
    deep: dict[str, Any] = answer({"literal": 1}, sid="x")
    for k in range(2000):
        deep = {"id": f"d{k}", "op": "if_enum", "value": "$v", "cases": {"a": [deep]}}
    assert {e.code for e in check({"steps": [deep]})} == {"SCHEMA"}


def sw_plan(cases: dict[str, Any], enum: Any = None) -> dict[str, Any]:
    schema = {"enum": enum} if enum is not None else ENUM
    sw = {"id": "s9", "op": "if_enum", "value": "$status", "cases": cases}
    return plan(search(), extract(out="status", schema=schema), sw)
