export DOCKER_CONTEXT := colima

GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0

.PHONY: test lint fmt env check-runtime

test:
	uv run pytest -m "not integration"
	cd firewall && go test ./...

lint:
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy libs $(wildcard services)
	cd firewall && go vet ./... && $(GOLANGCI_LINT) run

fmt:
	uv run ruff check --fix .
	uv run ruff format .
	cd firewall && gofmt -w .

env:
	cp -n env.example .env

check-runtime:
	./scripts/check-runtime.sh
