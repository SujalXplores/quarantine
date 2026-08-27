BIN := quarantine

build:
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o $(BIN) .

test:
	go test ./...

deps-proof:
	{ \
	  echo '=== go.mod ==='; cat go.mod; \
	  echo '=== go list -deps, packages from a module other than this one ==='; \
	  go list -deps -f '{{if .Module}}{{if ne .Module.Path "quarantine"}}{{.ImportPath}} from {{.Module.Path}}{{end}}{{end}}' ./... | grep . || echo '(none)'; \
	  echo '=== go list -deps, non-stdlib ==='; \
	  go list -deps ./... | grep '\.' | grep -vE '^(vendor/|crypto/internal/)' || echo '(none)'; \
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
	} > deps-proof.txt

repro: build
	sha256sum $(BIN)
	rm -f $(BIN)
	$(MAKE) build
	sha256sum $(BIN)

.PHONY: build test deps-proof repro
