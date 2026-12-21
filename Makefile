# check needs golangci-lint and govulncheck on PATH (brew install golangci-lint;
# go install golang.org/x/vuln/cmd/govulncheck@v1.11.0) and, for the database tests,
# BESFORT_TEST_DATABASE_URL (see CONTRIBUTING.md).

.PHONY: fast check open-core

fast:
	go build ./...
	go vet ./...
	go test -short ./...

# The MIT part must not depend on cx/.
open-core:
	! grep -rn --include='*.go' --exclude-dir=cx 'besfort-ai/besfort/cx' .

check: open-core
	go mod verify
	test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	go vet ./...
	go test -race -count=1 ./...
	scripts/wording.sh
	scripts/generate.sh --check
	golangci-lint run ./...
	govulncheck ./...
	scripts/third-party-notices.sh --check
