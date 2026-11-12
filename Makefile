VERSION ?= dev
LDFLAGS := -ldflags "-X main.version=$(VERSION)"
BIN := bin/keyvault
PREFIX ?= $(HOME)/.local
# Code-signing identity (see README, "Signing"). Strongly recommended: the
# keychain then trusts keyvault by this certificate, so a new build only
# needs `keyvault approve` instead of a dialog per secret. Empty = unsigned.
SIGN_ID ?=

.PHONY: build
build:
	go build -trimpath $(LDFLAGS) -o $(BIN) .
	@if [ -n "$(SIGN_ID)" ]; then \
		codesign --force --sign "$(SIGN_ID)" --identifier keyvault $(BIN) && echo "signed with $(SIGN_ID)"; \
	else \
		echo "note: unsigned build (set SIGN_ID, see README)"; \
	fi

# Release archive: one universal (arm64 + x86_64) binary, signed with SIGN_ID.
.PHONY: dist
dist:
	@test -n "$(SIGN_ID)" || { echo "dist needs SIGN_ID (the release signing certificate)"; exit 1; }
	mkdir -p dist/stage
	CGO_ENABLED=1 GOARCH=arm64 go build -trimpath $(LDFLAGS) -o dist/keyvault-arm64 .
	CGO_ENABLED=1 GOARCH=amd64 go build -trimpath $(LDFLAGS) -o dist/keyvault-amd64 .
	lipo -create -output dist/stage/keyvault dist/keyvault-arm64 dist/keyvault-amd64
	codesign --force --sign "$(SIGN_ID)" --identifier keyvault dist/stage/keyvault
	cp LICENSE README.md README.zh-CN.md dist/stage/
	tar -C dist/stage -czf dist/keyvault-$(VERSION)-darwin-universal.tar.gz .
	@echo "dist/keyvault-$(VERSION)-darwin-universal.tar.gz"

.PHONY: install
install: build
	mkdir -p $(PREFIX)/bin
	ln -sf "$(CURDIR)/$(BIN)" "$(PREFIX)/bin/keyvault"
	@echo "installed $(PREFIX)/bin/keyvault -> $(CURDIR)/$(BIN)"

.PHONY: test
test:
	go vet ./...
	go test -race ./...

# Run scripts/check-private.sh before every commit in this clone.
.PHONY: hooks
hooks:
	printf '#!/bin/sh\nexec scripts/check-private.sh\n' > .git/hooks/pre-commit
	chmod +x .git/hooks/pre-commit
	@echo "pre-commit check installed"
