BIN     := quarantine
PKG     := ./...
GOFLAGS := -trimpath -buildvcs=false -ldflags="-s -w -buildid="

.DEFAULT_GOAL := help

## help: list the targets
help:
	@echo "quarantine"
	@echo
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## /  /' | sort

## build: build the static binary
build:
	CGO_ENABLED=0 go build $(GOFLAGS) -o $(BIN) .

## test: run every test
test:
	go test $(PKG)

## cover: run tests with a coverage summary per package
cover:
	go test -cover $(PKG)

## fmt: fail if anything is not gofmt clean
fmt:
	@unformatted=$$(gofmt -l . | grep -v '^testdata/' || true); \
	if [ -n "$$unformatted" ]; then \
	  echo "not gofmt clean:"; echo "$$unformatted"; exit 1; \
	fi
	@echo "gofmt clean"

## vet: run go vet
vet:
	go vet $(PKG)

## check: fmt, vet, test and the dependency proof, in that order
check: fmt vet test deps-proof
	@echo "all checks passed"

## fixtures: write the offline fixture registry to testdata/fixtures
fixtures:
	go run ./testdata/gen

## metrics: regenerate docs/metrics.md from the working tree
metrics:
	@sh scripts/metrics.sh

## deps-proof: write the evidence that nothing outside the stdlib is imported
deps-proof:
	@mkdir -p docs
	@{ \
	  echo '=== go.mod ==='; cat go.mod; \
	  echo '=== go list -deps, packages from a module other than this one ==='; \
	  go list -deps -f '{{if .Module}}{{if ne .Module.Path "quarantine"}}{{.ImportPath}} from {{.Module.Path}}{{end}}{{end}}' $(PKG) | grep . || echo '(none)'; \
	  echo '=== go list -deps, non-stdlib ==='; \
	  go list -deps $(PKG) | grep '\.' | grep -vE '^(vendor/|crypto/internal/)' || echo '(none)'; \
	  echo '=== go mod graph ==='; \
	  go mod graph || echo '(empty)'; \
	  echo '=== notes ==='; \
	  echo 'go mod graph prints two edges naming go and toolchain. Those are the'; \
	  echo 'language and toolchain pseudo-modules Go 1.21 and later always emit.'; \
	  echo 'They are not requirements and there is no require block to remove.'; \
	  echo; \
	  echo 'The unfiltered form of the non-stdlib grep also prints vendor/golang.org/x'; \
	  echo 'paths and crypto/internal/entropy/v1.0.0. Those live inside the Go'; \
	  echo 'distribution: net/http alone pulls in 16 of them. Reproduce with'; \
	  echo '  go list -deps net/http | grep vendor/'; \
	  echo 'on an empty module. The first section above is the exact claim: no'; \
	  echo 'imported package belongs to any module except quarantine itself.'; \
	} > docs/deps-proof.txt
	@echo "wrote docs/deps-proof.txt"

## repro: build twice and show that both binaries hash the same
repro: build
	@sha256sum $(BIN)
	@rm -f $(BIN)
	@$(MAKE) --no-print-directory build
	@sha256sum $(BIN)

## demo: build, write fixtures, and start the proxy against them
demo: fixtures build
	./$(BIN) up -upstream testdata/fixtures

## clean: remove build output and the local cache
clean:
	rm -f $(BIN)
	rm -rf .quarantine

.PHONY: help build test cover fmt vet check fixtures metrics deps-proof repro demo clean
