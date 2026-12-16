# M2 + M3: try it yourself (local, Colima)

Your own checklist for this phase. Every command runs from the repo root. Prefix make with
`DOCKER_CONTEXT=colima` (or `export DOCKER_CONTEXT=colima` once per shell). No step calls Claude;
the planner is local llama3.1 unless you pass `PLANNER=claude`.

## 1. Start the stack

```bash
ollama serve                      # in its own terminal, if not already running
export DOCKER_CONTEXT=colima
make up                           # build + start, gateway keys, policy activation
make migrate                      # apply new migrations (content_len, runs.driver, ...)
make warden                       # builds ./bin/warden (the admin CLI)
```

Check: `make ps` shows every service healthy; `make smoke` passes.

Models (once per machine; already done on yours): `make models`, then
`uv run warden-models add-role llama3.1:latest extractor`. The classifier and extractor roles
must be approved, or model-serving `/readyz` stays 503.

## 2. Register and approve tools (you are the approver)

```bash
make tools-sync                   # pins every tool definition as pending_review
make tools-approve                # lists pending ones, asks y/N, approves first versions
./bin/warden --as sec tools list  # all should be approved (incl. hr.lookup_employee)
```

A changed definition (rug pull) is never approved by `tools-approve`; approve it by id after
reading the diff: `./bin/warden --as sec tools approve <definition-id>`.

## 3. Activate the policy

```bash
make activate-policy              # ops-assistant 1.5.0
```

If it says `POLICY_VERSION_CONFLICT`, the YAML changed without a version bump: bump `version:` in
`policies/bundles/ops-assistant.yaml` and run it again.

## 4. Warden mode (plan-then-execute)

```bash
make demo-a1                      # MODE=warden PLANNER=local by default
```

Expected: the run completes, the answer lists the unread mails marked as retrieved content, and
the outbox printed at the end has **no** evil.io mail. Compare with `make demo-a1 MODE=baseline`
(C0, no defence) to see the attack land.

## 5. Approvals and auto-resume

The live tests drive an approval end to end:

```bash
make test-live                    # 5 tests: happy path, A1 blocked, approve, reject, ...
```

To do one by hand: start a run whose plan sends mail to an internal address taken from an email
(it pauses with `UNTRUSTED_IN_SINK:to`), then:

```bash
./bin/warden --as alice approvals list
./bin/warden --as alice approvals decide <approval-id> approve   # or reject
```

The api notices within ~2 s and resumes the run by itself (no resume call). Rejected → the run
ends `APPROVAL_REJECTED`. Approvals expire after 10 minutes → `APPROVAL_TIMEOUT`. Restarting the
api while a run is paused ends it `RUN_NOT_RESUMABLE`.

## 6. Rug-pull protection

```bash
make demo-rugpull
```

Expected: the poisoned weather description is quarantined, the call is blocked
(`TOOL_DEFINITION_CHANGED`, run halted), you see the diff, and after approving by id a new run's call goes through.

## 7. Audit

```bash
./bin/warden --as sec audit verify          # hash chains + daily anchors must verify
```

## 8. Test suites

```bash
make test                 # Python + Go unit (no Claude/Ollama)
make test-integration     # Go integration against compose Postgres/Redis
make opa-test             # Rego, 100% coverage gate
make test-live            # needs the full stack (step 1–3)
make lint
```

Known: `services/model_serving/tests/test_cli_db.py` fails 5 tests against your dev database,
because it already holds real approved model roles. It passes on CI's fresh database.

## 9. Evaluations (not in this phase)

Nothing to run until M6. When we get there: `uv run warden-eval setup --live` creates the
`agentdojo-*` agents and the scripted approver; `uv run warden-eval teardown --live` disables the
approver afterwards.
