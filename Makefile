# Development tasks for the github.com/edanko/adcs-go module.
#
# Run "make" or "make help" to list the targets. CI runs the same commands the
# targets wrap, so "make check" locally is a close approximation of the test and
# lint workflows (the coverage floor is the same constant).

GO ?= go
GOLANGCI_LINT ?= golangci-lint
BINARY ?= out/adcscli

# Matches COVERAGE_FLOOR in .github/workflows/test.yml. Override it to inspect
# a branch that is deliberately below the gate.
COVERAGE_FLOOR ?= 90

.DEFAULT_GOAL := help

.PHONY: help tidy fmt vet lint test cover test-integration security build check all

help: ## Show this help.
	@printf 'Usage: make [target]\n\n'
	@printf 'Targets:\n'
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@printf '\nVariables: GO=%s BINARY=%s COVERAGE_FLOOR=%s\n' '$(GO)' '$(BINARY)' '$(COVERAGE_FLOOR)'

tidy: ## Update go.mod and go.sum, removing unused dependencies.
	$(GO) mod tidy

fmt: ## Format Go files (gofumpt when installed, gofmt otherwise).
	@if command -v gofumpt >/dev/null 2>&1; then \
		echo "gofumpt -l -w ."; \
		gofumpt -l -w .; \
	else \
		echo "gofmt -l -w ."; \
		gofmt -l -w .; \
	fi

vet: ## Run go vet.
	$(GO) vet ./...

lint: ## Run golangci-lint (same configuration as CI).
	@command -v $(GOLANGCI_LINT) >/dev/null 2>&1 || { \
		echo "$(GOLANGCI_LINT) not installed; install it with:" >&2; \
		echo "  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest" >&2; \
		exit 1; \
	}
	$(GOLANGCI_LINT) run ./...

test: ## Run the unit tests with the race detector, in shuffled order.
	$(GO) test -race -shuffle=on ./...

cover: ## Run the tests and fail if library coverage is below COVERAGE_FLOOR.
	@$(GO) test -race -shuffle=on -covermode=atomic -coverprofile=coverage.out ./...
	@$(GO) test -covermode=atomic -coverprofile=coverage-lib.out .
	@total=$$($(GO) tool cover -func=coverage-lib.out | awk '/^total:/ { sub("%", "", $$3); print $$3 }'); \
		echo "library package coverage: $$total% (floor: $(COVERAGE_FLOOR)%)"; \
		awk -v total="$$total" -v floor="$(COVERAGE_FLOOR)" \
			'BEGIN { if (total + 0 < floor + 0) { printf "coverage %s%% is below the %s%% floor\n", total, floor; exit 1 } }'
	@echo "profiles written to coverage.out and coverage-lib.out; view with: $(GO) tool cover -html=coverage-lib.out"

test-integration: ## Run the live-ADCS integration tests; skips when the ADCS_* variables are unset.
	@set -u; \
	if [ -z "$${ADCS_URL:-}" ] && [ -z "$${ADCS_CEP_URL:-}" ] && [ -z "$${ADCS_CES_URL:-}" ] && \
	   [ -z "$${ADCS_SCEP_URL:-}" ] && [ -z "$${ADCS_USERNAME:-}" ] && [ -z "$${ADCS_PASSWORD:-}" ]; then \
		echo "skipping: no ADCS_* variable is set"; \
		echo "set ADCS_URL (web enrollment), ADCS_CEP_URL (policy), ADCS_CES_URL (enrollment)"; \
		echo "and/or ADCS_SCEP_URL (SCEP/NDES); the SOAP and web tests need ADCS_USERNAME and ADCS_PASSWORD"; \
		exit 0; \
	fi; \
	missing=""; \
	if [ -n "$${ADCS_URL:-}" ] || [ -n "$${ADCS_CEP_URL:-}" ] || [ -n "$${ADCS_CES_URL:-}" ]; then \
		[ -n "$${ADCS_USERNAME:-}" ] || missing="$$missing ADCS_USERNAME"; \
		[ -n "$${ADCS_PASSWORD:-}" ] || missing="$$missing ADCS_PASSWORD"; \
	fi; \
	if [ -z "$${ADCS_URL:-}" ] && [ -z "$${ADCS_CEP_URL:-}" ] && [ -z "$${ADCS_CES_URL:-}" ] && [ -z "$${ADCS_SCEP_URL:-}" ]; then \
		missing="$$missing ADCS_URL|ADCS_CEP_URL|ADCS_CES_URL|ADCS_SCEP_URL"; \
	fi; \
	if [ -n "$$missing" ]; then \
		echo "incomplete integration configuration, missing:$$missing" >&2; \
		exit 1; \
	fi; \
	echo "$(GO) test -tags=integration -race -count=1 -v -run TestIntegration ./..."; \
	$(GO) test -tags=integration -race -count=1 -v -run TestIntegration ./...

security: ## Run govulncheck and gosec.
	@command -v govulncheck >/dev/null 2>&1 || { \
		echo "govulncheck not installed; install it with:" >&2; \
		echo "  go install golang.org/x/vuln/cmd/govulncheck@latest" >&2; \
		exit 1; \
	}
	@command -v gosec >/dev/null 2>&1 || { \
		echo "gosec not installed; install it with:" >&2; \
		echo "  go install github.com/securego/gosec/v2/cmd/gosec@latest" >&2; \
		exit 1; \
	}
	govulncheck ./...
	gosec -quiet ./...

build: ## Build the CLI into $(BINARY) (static, trimmed, no debug info).
	@mkdir -p $(dir $(BINARY))
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o $(BINARY) ./cli/adcscli
	@echo "built $(BINARY)"

check: tidy fmt vet lint test ## Run tidy, fmt, vet, lint and test.

all: check cover security ## Run every quality gate: check, coverage and security.
