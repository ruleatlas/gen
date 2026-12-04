BINARY  := ruleg
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet bench fmt release clean

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/ruleg

test:
	go test ./...

vet:
	go vet ./...

bench:
	go test -run '^$$' -bench . -benchmem ./internal/subsume

fmt:
	gofmt -w .

release:
	goreleaser release --clean

clean:
	rm -rf bin dist
