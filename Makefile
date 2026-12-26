# check needs golangci-lint and govulncheck on PATH (brew install golangci-lint;
# go install golang.org/x/vuln/cmd/govulncheck@v1.11.0) and, for the database tests,
# BESFORT_TEST_DATABASE_URL (see CONTRIBUTING.md).

.PHONY: fast check open-core slow-pages skipped

fast:
	go build ./...
	go vet ./...
	go test -short ./...
	@$(MAKE) --no-print-directory slow-pages skipped

# Shows which audit pages are over the time limit. Only the checks on GitHub fail for that,
# because a busy computer is slow for other reasons.
slow-pages:
	@go test -count=1 -v -run '^TestAuditIsFastWithManyRecords$$' ./internal/server | grep 'TOO SLOW' || true

# A skipped test looks like a passed one, so the last line says it.
skipped:
	@[ -n "$$BESFORT_TEST_DATABASE_URL" ] || echo "NOT TESTED: everything that needs a database, because BESFORT_TEST_DATABASE_URL is not set (see CONTRIBUTING.md)"

# The MIT part must not depend on cx/.
open-core:
	! grep -rn --include='*.go' --exclude-dir=cx 'besfort-ai/besfort/cx' .

check: open-core
	go mod verify
	test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	go vet ./...
	go test -race -count=1 ./...
	@$(MAKE) --no-print-directory slow-pages
	scripts/wording.sh
	scripts/generate.sh --check
	golangci-lint run ./...
	govulncheck ./...
	scripts/third-party-notices.sh --check
	scripts/release.sh --check
	@$(MAKE) --no-print-directory skipped
