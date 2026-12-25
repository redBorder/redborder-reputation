export GOFLAGS ?= -buildvcs=false

BINARY_NAME=redborder-reputation
BUILD_DIR=bin
VERSION ?= $(shell cat VERSION 2>/dev/null || echo "0.1.0")
GIT_COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
LDFLAGS=-s -w -X main.version=$(VERSION) -X main.gitCommit=$(GIT_COMMIT)

.PHONY: all build clean test vet run rpm srpm

all: build test

build:
	@mkdir -p $(BUILD_DIR)
	go build -ldflags="$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/$(BINARY_NAME)

test:
	go test -race ./...

vet:
	go vet ./...

run: build
	./$(BUILD_DIR)/$(BINARY_NAME) -config configs/config.yml

clean:
	rm -rf $(BUILD_DIR) coverage.out
	$(MAKE) -C packaging/rpm distclean 2>/dev/null || true

rpm:
	$(MAKE) -C packaging/rpm rpm

srpm:
	$(MAKE) -C packaging/rpm srpm
