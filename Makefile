VERSION ?= 0.2.10
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: fmt test vet build-linux dist

fmt:
	gofmt -w cmd internal

test:
	go test ./... -count=1

vet:
	go vet ./...

build-linux:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/rosflowd-linux-amd64 ./cmd/rosflowd

dist: test vet
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/rosflowd-linux-amd64 ./cmd/rosflowd
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/rosflowd-linux-arm64 ./cmd/rosflowd
