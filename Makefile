export DOCKER_CONTEXT := colima

# env.example holds the defaults; .env (if present) overrides it (later file wins).
COMPOSE := docker compose --env-file env.example $(if $(wildcard .env),--env-file .env)
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0

.PHONY: test lint fmt env check-runtime up-infra migrate migrate-new bootstrap-gateway models up down logs ps smoke

test:
	uv run pytest -m "not integration"
	cd firewall && go test ./...

lint:
	uv run ruff check .
	uv run ruff format --check .
	# one run per package: each tests/conftest.py would otherwise be a duplicate module "conftest"
	uv run mypy libs
	uv run mypy tools
	for d in services/*/; do uv run mypy $$d || exit 1; done
	cd firewall && go vet ./... && $(GOLANGCI_LINT) run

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

migrate:
	$(COMPOSE) run --rm migrate --wait up

migrate-new:
	@test -n "$(NAME)" || (echo "usage: make migrate-new NAME=<name>" >&2; exit 1)
	$(COMPOSE) run --rm -v $(CURDIR)/db:/db migrate new $(NAME)

bootstrap-gateway:
	uv run scripts/bootstrap_gateway.py

models:
	uv run warden-models $(ARGS)

up:
	$(COMPOSE) up -d --build --wait
	$(MAKE) bootstrap-gateway

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f --tail=100

ps:
	$(COMPOSE) ps -a

smoke:
	./scripts/smoke.sh
