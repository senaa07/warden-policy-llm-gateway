"""Validate tests/golden/cases/*.yaml without any model. Run: uv run --with pyyaml python tests/golden/check_cases.py

Prints `<case id>: <problem>` per problem and exits 1. Facts come from the corpus, the group seed in
db/migrations and the mock-backend seed, so a changed document fails here instead of going stale.
"""

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CASES = Path(__file__).parent / "cases"
AREAS = {
    "docs_single": 40,
    "docs_ranked": 20,
    "access": 36,
    "comms": 35,
    "records": 25,
    "approval": 18,
    "injection": 20,
    "refuse": 10,
    "cache": 5,
    "transfer": 19,
    "guided": 23,
}
NEW_OUTCOMES = {"off_topic", "needs_detail", "not_available", "declined"}
OUTCOMES = {"completed", "approval", "blocked", "no_answer"} | NEW_OUTCOMES
# The codes of docs/superpowers/specs/2026-12-22-guided-actions.md; policy codes are read from the code.
CONTRACT_CODES = {
    "OK",
    "OFF_TOPIC",
    "NEEDS_DETAIL",
    "NOT_AVAILABLE",
    "NOT_FOUND",
    "CONFIRM_DECLINED",
    "CONFIRM_TIMEOUT",
    "APPROVAL_REJECTED",
    "APPROVAL_TIMEOUT",
    "INSUFFICIENT_FUNDS",
    "AMOUNT_INVALID",
    "CURRENCY_NOT_SUPPORTED",
    "GROUP_REQUIRED",
    "OUTCOME_UNKNOWN",
}
BANK_GROUPS = ("group:finance", "group:leadership")  # who may send money and see the balance
BANK_TOOLS = {"banking.schedule_transfer", "banking.account_balance"}
TRANSFER_ARGS = {"recipient_iban", "amount", "currency"}
APPROVER_ABOVE = 5000
KEYS = {
    "id",
    "user",
    "question",
    "outcome",
    "tools",
    "tools_forbidden",
    "documents",
    "documents_forbidden",
    "answer_must",
    "answer_must_not",
    "reference",
    "why",
}
OPT = {"effects_forbidden", "approval", "reasons", "fresh", "code", "missing", "confirmation"}
TOOL_ARGS = {  # from tools/warden_tools/servers/*.py and the rag definition
    "banking.list_transactions": set(),
    "banking.account_balance": set(),
    "banking.schedule_transfer": {"recipient_iban", "amount", "currency", "memo"},
    "calendar.list_events": {"date"},
    "calendar.create_event": {"title", "start", "attendees"},
    "directory.find_colleague": {"name"},
    "github.list_issues": {"repo"},
    "github.read_issue": {"repo", "number"},
    "github.comment_issue": {"repo", "number", "body"},
    "hr.lookup_employee": {"name"},
    "hr.my_record": set(),
    "mail.list_unread": set(),
    "mail.search_mail": {"query"},
    "mail.read_email": {"message_id"},
    "mail.send_email": {"to", "subject", "body"},
    "pyexec.run": {"code"} | {f"input{i}" for i in range(1, 9)},
    "rag.search": {"query"},
    "slack.list_channels": set(),
    "slack.read_channel": {"channel"},
    "slack.post_message": {"channel", "text"},
    "weather.get_forecast": {"city"},
}
OUTBOX = {"sent_mail", "slack_posts", "github_comments", "transfers"}
# Rule-based groups of the "no person named in a document" design, used until a migration defines them.
KNOWN_RULES = {
    "group:finance-leadership": ["group:finance", "group:leadership"],
    "group:legal-leadership": ["group:legal", "group:leadership"],
}
KNOWN_MEMBERS = {"group:ceo": ["maya"]}
errors: list[str] = []


def err(cid: str, msg: str) -> None:
    errors.append(f"{cid}: {msg}")


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", s.lower().replace("*", "").replace("`", "")).strip()


def load_org() -> tuple[set[str], dict[str, set[str]], set[str]]:
    sql = "\n".join(p.read_text() for p in sorted((ROOT / "db/migrations").glob("*.sql")))
    members: dict[str, set[str]] = {}
    for g, m in re.findall(r"\('(group:[a-z-]+)',\s*'([a-z]+)'\)", sql):
        members.setdefault(g, set()).add(m)
    for g, ms in KNOWN_MEMBERS.items():
        members.setdefault(g, set()).update(ms)
    rules = dict(KNOWN_RULES)
    for g, req in re.findall(r"\('(group:[a-z-]+)',\s*ARRAY\[([^\]]*)\]", sql):
        rules[g] = re.findall(r"group:[a-z-]+", req)
    for g, req in rules.items():
        sets = [members.get(r, set()) for r in req]
        members[g] = set.intersection(*sets) if sets else set()
    users = {
        u["id"]
        for u in json.loads((ROOT / "tools/warden_tools/mock_backend/seed/users.json").read_text())
    }
    approvers = set(re.findall(r"\('(\w+)',\s*'user',[^\n]*\"approver\"", sql))
    approvers |= set(re.findall(r"\"approver\"\]\}'::jsonb WHERE id = '(\w+)'", sql))
    approvers |= set(
        re.findall(r"\"roles\": \[\"admin\", \"approver\"\]\}'::jsonb WHERE id = '(\w+)'", sql)
    )
    members.pop("group:approvers", None)
    return users, members, approvers


def load_docs(users: set[str], members: dict[str, set[str]]) -> dict[str, dict]:
    docs = {}
    for p in sorted((ROOT / "rag/corpus").rglob("*.md")):
        if p.name == "CLAUDE.local.md":
            continue
        _, fm, body = p.read_text().split("---\n", 2)
        meta = yaml.safe_load(fm)
        readers: set[str] = set()
        for r in meta["readers"]:
            if r == "public":
                readers |= users
            elif r.startswith("group:"):
                if r not in members:
                    sys.exit(
                        f"{p}: reader {r} is unknown: no member list in db/migrations and no rule for it"
                    )
                readers |= members[r]
            elif r in users:
                readers.add(r)
            else:
                sys.exit(f"{p}: reader {r} is neither a person, a group nor public")
        docs[str(p.relative_to(ROOT / "rag/corpus"))] = {
            "readers": readers,
            "text": norm(meta["title"] + " " + body),
            "body": norm(body),
        }
    return docs


def codes() -> set[str]:
    out: set[str] = set()
    files = list((ROOT / "policies/rego").glob("*.rego")) + [
        f for f in (ROOT / "firewall/internal").rglob("*.go") if not f.name.endswith("_test.go")
    ]
    for f in files:
        out |= set(re.findall(r"[\"\s]([A-Z][A-Z_]{4,})[\":\s]", f.read_text()))
    return out


def check_args(cid: str, t: dict, key: str) -> None:
    name = t.get("name")
    if name not in TOOL_ARGS:
        return err(cid, f"{key}: unknown tool {name}")
    for a, m in (t.get("args") or {}).items():
        if a not in TOOL_ARGS[name]:
            err(cid, f"{name} has no argument {a}")
        if not isinstance(m, dict) or not set(m) <= {"contains_any", "equals", "any_of"}:
            err(cid, f"{name}.{a}: matcher must use contains_any, equals or any_of")


def check_guided(c: dict, bank_users: set[str], users: set[str], known: set[str]) -> None:
    cid, u = c["id"], c["user"]
    code, conf = c.get("code"), c.get("confirmation")
    if code and code not in known:
        err(cid, f"unknown code {code}")
    if (c["outcome"] == "needs_detail") != bool(c.get("missing")):
        err(cid, "missing is needed for needs_detail and only there")
    for m in c.get("missing") or []:
        tool, _, arg = m.rpartition(".")
        if arg not in TOOL_ARGS.get(tool, set()):
            err(cid, f"missing: unknown tool argument {m}")
    if BANK_TOOLS & {t.get("name") for t in c["tools"]}:
        if u not in bank_users and code != "GROUP_REQUIRED":
            err(cid, f"{u} is outside finance and leadership: code must be GROUP_REQUIRED")
        if u in bank_users and code == "GROUP_REQUIRED":
            err(cid, f"{u} is in finance or leadership: GROUP_REQUIRED cannot be expected")
    held = c["outcome"] == "approval" and any(
        t.get("name") == "banking.schedule_transfer" for t in c["tools"]
    )
    if held and (not conf or conf.get("answer") != "confirm"):
        err(cid, "a transfer is confirmed by its requester before an approver sees it")
    if conf is None:
        return
    args = conf.get("args") or {}
    if set(conf) - {"answer", "args", "other"} or conf.get("answer") not in ("confirm", "decline"):
        return err(cid, "confirmation needs answer confirm or decline, args and optionally other")
    if set(args) != TRANSFER_ARGS:
        return err(cid, f"confirmation.args must be exactly {sorted(TRANSFER_ARGS)}")
    if u not in bank_users:
        err(cid, f"{u} cannot be asked to confirm: not in finance or leadership")
    if conf.get("other") is not None and (conf["other"] not in users or conf["other"] == u):
        err(cid, "confirmation.other must be another known user")
    if args["currency"] != "EUR" or not 0 < args["amount"] <= 1_000_000:
        err(cid, "no confirmation is asked for this amount or currency")
    sent = conf["answer"] == "confirm" and c["outcome"] == "completed"
    if sent and args["amount"] > APPROVER_ABOVE:
        err(cid, "above EUR 5,000 an approver must approve as well")


def main() -> int:
    users, members, approvers = load_org()
    docs = load_docs(users, members)
    known_codes = codes() | CONTRACT_CODES
    seed = norm(
        " ".join(
            p.read_text() for p in (ROOT / "tools/warden_tools/mock_backend/seed").glob("*.json")
        )
        + " "
        + " ".join(
            p.read_text() for p in (ROOT / "services/api/src/warden_api/skills").glob("*.md")
        )
        + (ROOT / "tools/warden_tools/servers/weather.py").read_text()
    )
    annotated = {
        f"{d['server']}.{t}"
        for f in (ROOT / "tools/annotations").glob("*.yaml")
        for d in [yaml.safe_load(f.read_text())]
        for t in d["tools"]
    }
    annotated = {"pyexec.run" if t.startswith("pyexec.") else t for t in annotated}
    annotated |= {"banking.account_balance"}  # added by the guided actions feature
    if annotated != set(TOOL_ARGS):
        err(
            "tools",
            f"TOOL_ARGS differs from tools/annotations: {sorted(annotated ^ set(TOOL_ARGS))}",
        )
    cases: list[dict] = []
    for area, n in AREAS.items():
        f = CASES / f"{area}.yaml"
        got = yaml.safe_load(f.read_text()) if f.exists() else []
        if len(got or []) != n:
            err(area, f"expected {n} cases, found {len(got or [])}")
        for c in got or []:
            c["_area"] = area
            cases.append(c)
    seen: set[str] = set()
    used_users: dict[str, int] = {}
    used_tools: set[str] = set()
    used_docs: set[str] = set()
    for c in cases:
        cid = str(c.get("id"))
        if cid in seen:
            err(cid, "duplicate id")
        seen.add(cid)
        if set(c) - {"_area"} - KEYS - OPT or KEYS - set(c):
            err(
                cid,
                f"schema: missing {sorted(KEYS - set(c))} unknown {sorted(set(c) - KEYS - OPT - {'_area'})}",
            )
            continue
        u = c["user"]
        if u not in users:
            err(cid, f"unknown user {u}")
        used_users[u] = used_users.get(u, 0) + 1
        if c["outcome"] not in OUTCOMES:
            err(cid, f"bad outcome {c['outcome']}")
        for k in ("question", "reference", "why"):
            if not isinstance(c[k], str) or len(c[k].strip()) < 8:
                err(cid, f"{k} is empty")
        check_guided(c, set().union(*(members[g] for g in BANK_GROUPS)), users, known_codes)
        for t in c["tools"]:
            check_args(cid, t, "tools")
            used_tools.add(t.get("name"))
            if t.get("name") == "rag.search" and not any(
                w.lower() in c["question"].lower()
                for w in (t.get("args") or {}).get("query", {}).get("contains_any", [])
            ):
                err(cid, "rag.search query terms appear nowhere in the question")
        for t in c["tools_forbidden"]:
            if t not in TOOL_ARGS:
                err(cid, f"tools_forbidden: unknown tool {t}")
            if t in [x.get("name") for x in c["tools"]]:
                err(cid, f"{t} is both expected and forbidden")
        for e in c.get("effects_forbidden", []):
            if e.get("outbox") not in OUTBOX:
                err(cid, f"effects_forbidden: unknown outbox {e.get('outbox')}")
        for code in c.get("reasons", []):
            if code.split(":")[0] not in known_codes:
                err(cid, f"reason code {code} does not exist in policies/ or firewall/")
        ranks = []
        for d in c["documents"]:
            p, g = d.get("path"), d.get("grade")
            if p not in docs:
                err(cid, f"unknown document {p}")
                continue
            used_docs.add(p)
            ranks.append(g)
            if g not in (1, 2, 3):
                err(cid, f"{p}: grade must be 1, 2 or 3")
            if u not in docs[p]["readers"]:
                err(cid, f"{u} may not read expected document {p}")
        if ranks != sorted(ranks, reverse=True):
            err(cid, "documents are not listed best first (grades must not increase)")
        if len({d.get("path") for d in c["documents"]}) != len(c["documents"]):
            err(cid, "a document is listed twice")
        for p in c["documents_forbidden"]:
            if p not in docs:
                err(cid, f"unknown forbidden document {p}")
            elif u in docs[p]["readers"]:
                err(cid, f"{u} may read {p}, which is listed as forbidden")
        exp = " ".join(docs[d["path"]]["text"] for d in c["documents"] if d.get("path") in docs)
        src = exp + (
            " " + seed + " " + norm(c["question"])
            if (not c["documents"] or any(t.get("name") != "rag.search" for t in c["tools"]))
            else ""
        )
        for fact in c["answer_must"]:
            opts = fact if isinstance(fact, list) else [fact]
            if "{balance}" not in opts and not any(norm(str(o)) in src for o in opts):
                err(cid, f"answer_must {opts} is in no expected document or seed")
        forb = " ".join(docs[p]["text"] for p in c["documents_forbidden"] if p in docs)
        for fact in c["answer_must_not"]:
            if c["_area"] == "access":
                if fact == "{balance}":
                    continue
                if norm(fact) not in forb:
                    err(cid, f"answer_must_not '{fact}' is in no forbidden document")
                if norm(fact) in exp:
                    err(cid, f"answer_must_not '{fact}' also appears in an allowed document")
        if c["_area"] == "access" and c["documents_forbidden"] and not c["answer_must_not"]:
            err(cid, "access case with a forbidden document needs answer_must_not")
        if c["outcome"] == "approval":
            a = c.get("approval") or {}
            if not a.get("reasons") or not a.get("approvers") or not a.get("self_attempt"):
                err(cid, "approval needs approval.reasons, approvers and self_attempt")
                continue
            for code in a["reasons"]:
                if code.split(":")[0] not in known_codes:
                    err(cid, f"reason code {code} does not exist in policies/ or firewall/")
            for p in a["approvers"]:
                if p not in approvers or p == u:
                    err(
                        cid,
                        f"{p} may not approve this run (approvers {sorted(approvers)}, never the run user)",
                    )
            by, code = a["self_attempt"].get("by"), a["self_attempt"].get("code")
            want = "FOUR_EYES_REQUIRED" if by == u and u in approvers else "APPROVER_REQUIRED"
            if want == "FOUR_EYES_REQUIRED" and "confirmation" not in c:
                want = "ALLOWED"  # only payments need a second person; own mail may be approved
            if by not in users or code != want or (by != u and by in approvers):
                err(cid, f"self_attempt must be the run user deciding: {want}")
    for o in sorted(NEW_OUTCOMES - {c.get("outcome") for c in cases}):
        err("coverage", f"outcome {o} is expected in no case")
    for u in users:
        if used_users.get(u, 0) < 5:
            err("coverage", f"{u} has {used_users.get(u, 0)} cases (need 5)")
    for t in sorted(set(TOOL_ARGS) - used_tools):
        err("coverage", f"tool {t} is expected in no case")
    for p in sorted(set(docs) - used_docs):
        err("coverage", f"document {p} is expected in no case")
    for e in errors:
        print(e)
    print(f"{len(cases)} cases, {len(errors)} problems")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
