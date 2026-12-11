.PHONY: help install dev-install dev setup test test-quick lint lint-fix format format-check vet check fix build run release-snapshot clean all ci
.DEFAULT_GOAL := help

BINARY  := osv-security-tool
PKG     := github.com/flatcar/osv-security-tool
CMD_DIR := ./cmd/$(BINARY)
BIN_DIR := bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X $(PKG)/internal/cli.Version=$(VERSION)

help: ## 📋 Show this help message
	@echo "Available commands:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

install: ## 📦 Download and verify module dependencies
	go mod download
	go mod verify

dev-install: install ## 🛠️ Sync dev tool dependencies (go.mod tool directives)
	go mod tidy

test: ## 🧪 Run tests with race detector and coverage
	go tool gotestsum --format=short-verbose -- -race -covermode=atomic -coverprofile=coverage.txt ./...

test-quick: ## ⚡ Run tests without coverage or network (-short)
	go tool gotestsum --format=short -- -short ./...

lint: ## 🔍 Run linting checks
	go tool golangci-lint run ./...

lint-fix: ## 🔧 Run linting and fix auto-fixable issues
	go tool golangci-lint run --fix ./...

format: ## 🎨 Format code (gofmt + goimports via golangci-lint)
	go tool golangci-lint fmt ./...

format-check: ## ✅ Check formatting without making changes
	go tool golangci-lint fmt --diff ./...

vet: ## 🏷️ Run go vet
	go vet ./...

check: ## 🔎 Run all checks (format-check, lint, vet, test)
	$(MAKE) format-check
	$(MAKE) lint
	$(MAKE) vet
	$(MAKE) test
	@echo "✅ All checks passed!"

fix: ## 🔧 Fix formatting and auto-fixable linting issues
	$(MAKE) format
	$(MAKE) lint-fix

build: ## 📦 Build the binary
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) $(CMD_DIR)

run: ## 🚀 Run the CLI (pass args with ARGS='...')
	go run $(CMD_DIR) $(ARGS)

release-snapshot: ## 🎁 Build a local release snapshot with goreleaser
	go tool goreleaser release --snapshot --clean

clean: ## 🧹 Clean build artifacts
	rm -rf $(BIN_DIR) dist coverage.txt coverage.html

all: ## 🎯 Run complete workflow (setup, fix, check, build)
	$(MAKE) dev-install
	$(MAKE) fix
	$(MAKE) check
	$(MAKE) build

dev: dev-install ## 🚀 Alias for dev-install
setup: dev-install ## ⚙️ Alias for dev-install
ci: check ## 🤖 Run all CI checks locally
