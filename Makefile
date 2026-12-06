BINARY_NAME=kmra
BUILD_DIR=bin
GO_FILES=$(shell find . -name "*.go" -type f)

.PHONY: all build test bench lint fmt cover vuln docker-build clean help

all: lint test build

build:
	@echo "==> Building kmra binary..."
	@mkdir -p $(BUILD_DIR)
	go build -ldflags "-X main.Version=v1.1.0 -X main.GitCommit=$(shell git rev-parse --short HEAD 2>/dev/null || echo 'dev')" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/kmra

test:
	@echo "==> Running unit tests..."
	go test -v -race -cover ./...

bench:
	@echo "==> Running benchmark tests..."
	go test -bench=. -benchmem ./...

lint:
	@echo "==> Running golangci-lint..."
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run; \
	else \
		echo "golangci-lint is not installed. Skipping..."; \
	fi

fmt:
	@echo "==> Checking gofmt..."
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

docker-build:
	@echo "==> Building Docker image..."
	docker build -t bhuvan-somisetty/kmra:latest .

clean:
	@echo "==> Cleaning build directory..."
	rm -rf $(BUILD_DIR)

help:
	@echo "kmra Development Makefile"
	@echo "  make build         Build kmra executable binary"
	@echo "  make test          Run unit tests with race detector"
	@echo "  make bench         Run performance benchmark suite"
	@echo "  make lint          Execute golangci-lint code checks"
	@echo "  make docker-build  Build production multi-stage Docker image"
