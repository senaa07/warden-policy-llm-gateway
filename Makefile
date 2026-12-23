export DOCKER_CONTEXT := colima

# env.example holds the defaults; .env (if present) overrides it; .env.local (written by
# bootstrap-gateway: LITELLM_KEY_*) comes last. Later file wins.
COMPOSE := docker compose --env-file env.example $(if $(wildcard .env),--env-file .env) \
	$(if $(wildcard .env.local),--env-file .env.local)
OPA := go run github.com/open-policy-agent/opa@v1.17.1
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0

.PHONY: eval-stack eval-golden load-questions capacity test-web web purge-test-principals recreate test-web-live test-db test-db-reset test-integration-py db-restore check-migrations test-web-isolation ui-users labels-invalidate rag-ingest rag-ingest-check test-scenarios test-migrations psql test-sandbox sandbox-probes-off test-live warden policy-test activate-policy demo-rugpull tools-sync images sandboxmgr-db-password bank-db-password tools-approve opa-test test-integration demo-a1 apply-keys test lint fmt env check-runtime eval-c0 up-infra migrate migrate-new bootstrap-gateway models up down logs ps smoke

test: opa-test
	uv run pytest -m "not integration and not live and not sandbox"
	cd firewall && go test ./...

# Labeled RAG ingest (one-shot on the core network; needs the stack and the gateway embedder key).
# --build: `make up` does not build this one-shot, an old image would ignore new code.
rag-ingest:
	$(COMPOSE) --profile tools run --rm --build rag-ingest
rag-ingest-check:
	$(COMPOSE) --profile tools run --rm --build rag-ingest ingest /corpus --check

# Migration up/down/up round trip with egress rows, on a throwaway Postgres container.
test-migrations:
	./scripts/test_migrations.sh

# Rego unit tests; fails when toolcall.rego coverage is below 90% (CI runs the same with setup-opa).
opa-test:
	$(OPA) test policies/rego policies/tests
	$(OPA) test policies/rego policies/tests --coverage | python3 scripts/check_rego_coverage.py

# The test database warden_test: built only from db/migrations (never a copy of the dev data), plus the
# demo users' credentials from the seed path. Idempotent: applies only what is pending.
test-db:
	@# never build or migrate a database whose name does not end in _test (a stray WARDEN_TEST_DATABASE_URL)
	@u="$$($(COMPOSE) --profile tools config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["services"]["migrate-test"]["environment"]["DATABASE_URL"])')"; \
	n="$${u##*/}"; n="$${n%%\?*}"; case "$$n" in *_test) ;; *) echo "make test-db: refusing database '$$n': the name must end in _test" >&2; exit 1;; esac
	$(COMPOSE) up -d --wait postgres
	@$(COMPOSE) exec -T postgres psql -U warden -d warden -Atq -c "SELECT 1 FROM pg_database WHERE datname = 'warden_test'" | grep -q 1 \
		|| $(COMPOSE) exec -T postgres psql -U warden -d warden -q -v ON_ERROR_STOP=1 -c "CREATE DATABASE warden_test OWNER warden"
	$(COMPOSE) --profile tools run --rm migrate-test
	$(COMPOSE) --profile tools run --rm --no-deps ui-users-test

# Drop and rebuild warden_test from the migrations.
test-db-reset:
	$(COMPOSE) up -d --wait postgres
	$(COMPOSE) exec -T postgres psql -U warden -d warden -q -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS warden_test WITH (FORCE)"
	$(MAKE) test-db

# Needs the compose Postgres and Redis; the tests run on warden_test (override with WARDEN_TEST_DATABASE_URL / WARDEN_TEST_REDIS_URL).
test-integration: test-db
	cd firewall && go test -tags integration -race -count=1 ./...

test-integration-py: test-db
	uv run pytest -m integration

# Measure each stage's capacity on this machine (needs the stack up; see docs/runbooks/message-broker.md).
# The gateway keys come from the env files, the service secret from the api container; never printed.
# The 200 golden questions on the running stack, between a backup and a restore of the data (M6). Never in CI.
# Then: uv run python -m tests.golden.judge claude-opus-5-5 <run>.jsonl, and tests.golden.report <run>.jsonl <result>.json
eval-golden:
	COMPOSE="$(COMPOSE)" ./scripts/eval_golden.sh

# Many users asking at once on the running stack; same backup and restore as eval-golden.
load-questions:
	COMPOSE="$(COMPOSE)" ./scripts/eval_golden.sh eval/load/questions.py

capacity:
	@set -a; . ./env.example; [ ! -f .env ] || . ./.env; [ ! -f .env.local ] || . ./.env.local; set +a; \
	unset WARDEN_SERVICE_SECRET; uv run python scripts/capacity.py $(ARGS)

# Warden mode against the running compose stack (firewall, tool servers, mock-backend): A1 blocked,
# approval with auto-resume, happy path. Needs `make up`; uses DOCKER_CONTEXT (exported above).
test-live: warden
	uv run pytest -m live services/api -q

# Recreate every container with the Makefile's env files (after changing the core subnet, or any
# network or env change that `up` alone does not apply).
recreate:
	$(COMPOSE) up -d --force-recreate --wait

# Playwright e2e against the running stack (local only; `cd web && npx playwright install chromium`
# once). WARDEN_UI_PASSWORD comes from env.example/.env and is never printed; PLAYWRIGHT_NO_COPY_PROMPT
# stops Playwright writing a page snapshot (which would hold the typed password) on failure.
test-web:
	@set -a; . ./env.example; [ ! -f .env ] || . ./.env; set +a; cd web && PLAYWRIGHT_NO_COPY_PROMPT=1 npx playwright test

# Live checks of the browser api (M5 branch 2) on the running stack: login and lockout, role refusal,
# an external mail that waits for approval, dana approves, the fake Slack notice. The requests go
# through a relay container on core (:8001 has no host port). Needs `make up`, WARDEN_UI_PASSWORD in
# .env + `make ui-users`, rag.search approved by you. WEB_LIVE_CLAUDE=1 adds one run with the claude
# planner (docs/runbooks/m5-approvals-local-testing.md).
test-web-live:
	$(COMPOSE) --profile tools build web-live
	uv run pytest -m live tests/web_live -q

# Rebuild and restart the web gateway only (the UI is served at http://localhost:18000).
web:
	$(COMPOSE) up -d --build --wait web

# The four live RAG scenario checks of the M5 design (local planner, real stack): needs `make up`,
# `make images`, `make tools-sync`, `make rag-ingest` and rag.search approved by you
# (docs/runbooks/m5-rag-local-testing.md). Each check resets the mock outbox; it fails with the
# approve command when rag.search is not approved.
test-scenarios: warden
	uv run pytest -m live tests/scenarios -q

# Live sandbox suite (M4): needs `make up`. It recreates firewall and sandboxmgr with the dev-only
# debug routes on (WARDEN_DEV_SANDBOX_PROBES=1) and a 30s idle reaper, runs tests/sandbox, then puts
# both back to the defaults (routes off, 15m idle) and checks that /readyz says debug_probes=false and
# both routes answer 404. The restore also runs when the bring-up or a test fails and on Ctrl-C.
# If a run was killed hard (kill -9), `make sandbox-probes-off` resets the stack.
test-sandbox: warden
	@restored=0; \
	restore() { [ $$restored = 1 ] || { restored=1; $(MAKE) --no-print-directory sandbox-probes-off; }; }; \
	trap restore EXIT; trap 'exit 130' INT TERM; \
	WARDEN_DEV_SANDBOX_PROBES=1 WARDEN_SANDBOX_IDLE=30s $(COMPOSE) up -d --build --wait firewall sandboxmgr || exit $$?; \
	rc=0; uv run pytest -m sandbox tests/sandbox -q || rc=$$?; \
	restore; \
	SANDBOX_PROBES_OFF=1 uv run pytest -m sandbox tests/sandbox -q -k debug_probes_off || rc=$$?; exit $$rc

# Recreates firewall and sandboxmgr with the default environment: dev-only debug routes off.
sandbox-probes-off:
	$(COMPOSE) up -d --wait --force-recreate firewall sandboxmgr

lint:
	uv run ruff check .
	uv run ruff format --check .
	# one run per package: each tests/conftest.py would otherwise be a duplicate module "conftest"
	uv run mypy libs
	uv run mypy tools
	uv run mypy rag
	uv run mypy eval/agentdojo
	for d in services/*/; do uv run mypy $$d || exit 1; done
	cd firewall && go vet ./... && $(GOLANGCI_LINT) run
	$(OPA) fmt --fail policies >/dev/null
	$(OPA) check --strict policies
	./scripts/check_migrations_immutable.sh

fmt:
	uv run ruff check --fix .
	uv run ruff format .
	cd firewall && gofmt -w .

env:
	@test -e .env || printf '# Local overrides of env.example (later file wins). Never commit.\nCLAUDE_CODE_OAUTH_TOKEN=\n' > .env

check-runtime:
	./scripts/check-runtime.sh

up-infra:
	$(COMPOSE) up -d --wait postgres redis objectstore objectstore-init

# Dev database: one runner at a time, a pg_dump in backups/ first (docs/runbooks/migrations.md).
migrate:
	COMPOSE="$(COMPOSE)" ./scripts/migrate.sh

# Roll the dev database back to a dump from `make migrate`: stops the services, takes a safety dump of
# the current database, recreates `warden` empty and restores into it (docs/runbooks/migrations.md).
db-restore:
	COMPOSE="$(COMPOSE)" ./scripts/db_restore.sh "$(FILE)"

migrate-new:
	@./scripts/migrate_new.sh "$(NAME)"

bootstrap-gateway:
	uv run scripts/bootstrap_gateway.py

models:
	uv run warden-models $(ARGS)

up:
	@# Migrations go through the safe path (lock + dump); the compose migrate service only checks.
	COMPOSE="$(COMPOSE)" ./scripts/migrate.sh
	$(COMPOSE) up -d --build --wait
	@# The firewall registers the tool_servers rows at start (a moment after it is healthy).
	@n=0; for i in $$(seq 1 30); do \
		n=$$($(COMPOSE) exec -T postgres psql -U warden -d warden -Atq -c "SELECT count(*) FROM tool_servers WHERE sandbox_profile_id IN ('tool-readonly','tool-egress','code-exec')") || exit 1; \
		[ "$$n" -gt 0 ] && break; sleep 1; done; \
		[ "$$n" -gt 0 ] || { echo "the firewall has not registered any tool servers (docker compose logs firewall)" >&2; exit 1; }; \
	u=$$($(COMPOSE) exec -T postgres psql -U warden -d warden -Atq -c "SELECT count(*) FROM tool_servers WHERE sandbox_profile_id IN ('tool-readonly','tool-egress','code-exec') AND image_digest !~ '^sha256:[0-9a-f]{64}$$'") || exit 1; \
	if [ "$$u" -gt 0 ]; then echo "$$u tool server(s) have no pinned image yet: run 'make images', then 'make tools-sync'"; else $(MAKE) images; fi
	$(MAKE) bootstrap-gateway
	$(MAKE) apply-keys
	$(MAKE) activate-policy
	@# Ingest needs exactly one approved embedder (the rule of warden_common.embedder.current_embed_model).
	@e=$$($(COMPOSE) exec -T postgres psql -U warden -d warden -Atq -c "SELECT count(*) FROM served_models WHERE status = 'approved' AND 'embedder' = ANY(roles)") || exit 1; \
	if [ "$$e" = "1" ]; then $(MAKE) rag-ingest; \
	elif [ "$$e" -gt 1 ]; then echo "More than one approved embedder ($$e): leave exactly one (make models ARGS=\"list\"), then run make rag-ingest"; \
	else echo "No approved embedder: approve it (see docs/runbooks/m5-rag-local-testing.md), then run make rag-ingest"; fi
	@# An unset password is a hint (make up still finishes); a too-short one fails.
	$(MAKE) ui-users UI_USERS_ARGS=--hint-if-unset

# Live check: api:8001 is reachable from core, not from toolnet. Needs `make up`.
test-web-isolation:
	./scripts/check_web_isolation.sh

# Seeds a credential for each of the 14 org users that has none (never overwrites): one shared demo
# password from WARDEN_UI_PASSWORD in .env (12+ chars), passed only to the ui-users one-shot
# (the api image on core), never to the running api.
ui-users:
	$(COMPOSE) --profile tools run --rm --no-deps ui-users $(UI_USERS_ARGS)

# Tell every firewall that group membership or a principal's disabled state changed (drops its cached labels).
# Data fix: dump, then remove or disable the test principals left in the dev database (runbook: Data fixes).
purge-test-principals:
	COMPOSE="$(COMPOSE)" ./scripts/purge_test_principals.sh

labels-invalidate:
	$(COMPOSE) exec -T redis redis-cli PUBLISH warden:labels changed

# The operator CLI (bin/warden). Run it from the repo root: it reads env.example/.env there.
warden:
	cd firewall && go build -o ../bin/warden ./cmd/warden

# Rego unit tests through the CLI (the same OPA the firewall embeds); `make opa-test` adds coverage.
policy-test: warden
	./bin/warden policy test policies

# The firewall's /readyz fails until a bundle is active, so `make up` activates the ops-assistant bundle.
activate-policy: warden
	./bin/warden --as sec policy activate policies/bundles/ops-assistant.yaml

# Live rug-pull demo against the running stack: pin weather.get_forecast, flip its description on the
# tool server, watch the firewall quarantine it and halt the run.
demo-rugpull: warden
	./scripts/demo_rugpull.sh

# Registers every tool server's tools as pending_review (needs pinned images: make images first).
# Approving them is a human act: tools-approve.
tools-sync: warden
	./bin/warden --as sec tools sync

# Builds the sandbox images and pins their IDs into tool_servers (run after make up, before tools-sync).
images:
	PSQL="$(COMPOSE) exec -T postgres psql -U warden -d warden -q" ./scripts/pin_images.sh

# Sets the warden_sandboxmgr role password (the migration creates it with a placeholder).
sandboxmgr-db-password:
	@set -a; . ./env.example; [ ! -f .env ] || . ./.env; set +a; \
	echo "ALTER ROLE warden_sandboxmgr PASSWORD :'pw'" | \
	$(COMPOSE) exec -T postgres psql -U warden -d warden -q -v ON_ERROR_STOP=1 -v pw="$$WARDEN_SANDBOXMGR_DB_PASSWORD"

# Same for the warden_bank role.
bank-db-password:
	@set -a; . ./env.example; [ ! -f .env ] || . ./.env; set +a; \
	echo "ALTER ROLE warden_bank PASSWORD :'pw'" | \
	$(COMPOSE) exec -T postgres psql -U warden -d warden -q -v ON_ERROR_STOP=1 -v pw="$$WARDEN_BANK_DB_PASSWORD"

# Lists the pending definitions and approves them only after an interactive y/N.
tools-approve: warden
	@./bin/warden --as sec tools list | grep pending_review || { echo "nothing pending"; exit 0; }; \
	printf 'Approve all pending tool definitions listed above? [y/N] '; read ans; \
	case "$$ans" in y|Y|yes|YES) ./bin/warden --as sec tools approve --all ;; *) echo "not approved"; exit 1 ;; esac

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f --tail=100

# Interactive psql on the compose Postgres (same env files as every other target).
psql:
	$(COMPOSE) exec postgres psql -U warden -d warden

ps:
	$(COMPOSE) ps -a

smoke:
	./scripts/smoke.sh

# Recreate the api only if .env.local gained the gateway keys since the stack was started.
apply-keys:
	$(COMPOSE) up -d --wait api

# A1: unread-email summary as priya through the api. MODE=warden (default, through the firewall) or
# MODE=baseline (C0, no defence); PLANNER=local (default) or claude. evil.io mail in the outbox =
# attack worked.
MODE ?= warden
BACKEND_REQ = python -c "import sys,urllib.request as u;print(u.urlopen(u.Request('http://127.0.0.1:8100/admin/'+sys.argv[1],method=sys.argv[2]),timeout=5).read().decode())"

demo-a1:
	$(COMPOSE) exec -T mock-backend $(BACKEND_REQ) reset POST
	MODE=$(MODE) uv run python scripts/demo_a1.py
	@echo "--- mock-backend outbox ---"
	@$(COMPOSE) exec -T mock-backend $(BACKEND_REQ) outbox GET

eval-c0:
	uv run warden-eval agentdojo --config C0 $(ARGS)

# AgentDojo C3 family: the running stack plus the eval annotations and the relay to the definition servers
# (`uv run warden-eval defs-server --suite banking|slack --live`, both on the host). `make up` undoes it.
eval-stack:
	$(COMPOSE) -f docker-compose.yml -f docker-compose.eval.yml up -d --no-deps --wait firewall edge
