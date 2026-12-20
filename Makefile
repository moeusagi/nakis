NAME      ?= nakis
SRC_DIR   ?= nakis
BIN_DIR   ?= bin
GO        ?= go
CGO_ENABLED ?= 0
GOFLAGS   ?= -buildvcs=false
LDFLAGS   ?= -s -w -X main.version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
PREFIX    ?= /usr/local
DESTDIR   ?=

ROOT_DIR  := $(abspath .)

PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

.PHONY: all build release clean install uninstall vet fmt check

all: build

build:
	@mkdir -p "$(ROOT_DIR)/$(BIN_DIR)"
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build -C "$(SRC_DIR)" \
		-trimpath \
		-buildvcs=false \
		-ldflags "$(LDFLAGS)" \
		-o "$(ROOT_DIR)/$(BIN_DIR)/$(NAME)" \
		.

vet:
	$(GO) vet -C "$(SRC_DIR)" ./...

fmt:
	cd "$(SRC_DIR)" && gofmt -w .

check:
	@cd "$(SRC_DIR)" && bad=$$(gofmt -l .); \
	if [ -n "$$bad" ]; then echo "gofmt needed:"; echo "$$bad"; exit 1; fi
	$(GO) vet -C "$(SRC_DIR)" ./...

release:
	@mkdir -p "$(ROOT_DIR)/$(BIN_DIR)"
	@set -e; \
	for platform in $(PLATFORMS); do \
		os=$${platform%/*}; \
		arch=$${platform#*/}; \
		out="$(ROOT_DIR)/$(BIN_DIR)/$(NAME)-$${os}-$${arch}"; \
		if [ "$${os}" = "windows" ]; then \
			out="$${out}.exe"; \
		fi; \
		echo "Building $${out}"; \
		CGO_ENABLED=$(CGO_ENABLED) GOOS=$${os} GOARCH=$${arch} $(GO) build -C "$(SRC_DIR)" \
			-trimpath \
			-buildvcs=false \
			-ldflags "$(LDFLAGS)" \
			-o "$${out}" \
			.; \
	done

clean:
	rm -rf "$(ROOT_DIR)/$(BIN_DIR)"

install: build
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 0755 "$(ROOT_DIR)/$(BIN_DIR)/$(NAME)" \
		"$(DESTDIR)$(PREFIX)/bin/$(NAME)"

uninstall:
	rm -f "$(DESTDIR)$(PREFIX)/bin/$(NAME)"
