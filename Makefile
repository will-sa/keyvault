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

.PHONY: install
install: build
	mkdir -p $(PREFIX)/bin
	ln -sf "$(CURDIR)/$(BIN)" "$(PREFIX)/bin/keyvault"
	@echo "installed $(PREFIX)/bin/keyvault -> $(CURDIR)/$(BIN)"

.PHONY: test
test:
	go vet ./...
	go test -race ./...
