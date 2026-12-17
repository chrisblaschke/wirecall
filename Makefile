GO := mise x go@1.26.11 -- go
BUILD := CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags="-s -w"

.PHONY: build test vet verify-zdr prove-zdr prove-zdr-live bench fmt clean

build:
	$(BUILD) -o wirecall ./cmd/wirecall

test:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

# AST rules R1-R12 only (fast).
verify-zdr:
	$(GO) test -count=1 -run '^TestVerifyRepo$$' -v ./internal/zdrverify

# The full suite; add --sudo-unshare where user namespaces are restricted.
prove-zdr:
	scripts/prove-zdr.sh

# Adds the strace trace-completeness check against the real network.
prove-zdr-live:
	scripts/prove-zdr.sh --live

bench:
	$(GO) test -run '^$$' -bench=. -benchmem ./...

fmt:
	$(GO) fmt ./...

clean:
	$(GO) clean ./...
	rm -f wirecall coverage.out
