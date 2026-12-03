BINARY  := tfplan-lens
PKG     := ./cmd/tfplan-lens
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BIN_DIR := bin

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z_-]+:.*##/ {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: build
build: ## Build the binary into ./bin
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) $(PKG)

.PHONY: install
install: ## Install the binary into $GOPATH/bin
	go install -trimpath -ldflags "$(LDFLAGS)" $(PKG)

.PHONY: test
test: ## Run all tests
	go test ./...

.PHONY: test-race
test-race: ## Run all tests with the race detector
	go test -race -count=1 ./...

.PHONY: cover
cover: ## Run tests with coverage and open the report
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

.PHONY: golden
golden: ## Regenerate golden files after an intentional output change
	go test ./internal/render -update
	@git --no-pager diff --stat -- testdata/golden || true

.PHONY: fmt
fmt: ## Format the code
	gofmt -w .

.PHONY: lint
lint: ## Check formatting and run go vet
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	go vet ./...

.PHONY: check
check: lint test-race ## Run everything CI runs

.PHONY: demo
demo: build ## Show the summary for every sample plan
	@for f in testdata/fixtures/*.json; do \
		printf "\n\033[1m=== %s ===\033[0m\n" "$$f"; \
		$(BIN_DIR)/$(BINARY) --color=always $$f; \
	done

.PHONY: snapshot
snapshot: ## Build release archives locally with GoReleaser (no publish)
	goreleaser release --snapshot --clean

.PHONY: release-check
release-check: ## Validate the GoReleaser config
	goreleaser check

.PHONY: clean
clean: ## Remove build output
	rm -rf $(BIN_DIR) dist coverage.out
