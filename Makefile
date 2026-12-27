# netmon build entry points
GO      ?= go
VERSION ?= 1.0.0

.PHONY: all build build-go build-windows dist frontend test race bench vet vet-windows clean doctor

all: build

frontend:
	cd frontend && npm ci && npm run build

# Single self-contained binary (frontend embedded via go:embed). cgo is required (libpcap, libproc).
build: frontend
	CGO_ENABLED=1 $(GO) build -trimpath -ldflags "-s -w" -o netmon ./cmd/netmon

# Backend only (uses the frontend already present in internal/webui/dist)
build-go:
	CGO_ENABLED=1 $(GO) build -trimpath -ldflags "-s -w" -o netmon ./cmd/netmon

# Windows build: pure Go, no cgo, no Npcap. Can be cross-compiled from macOS/Linux.
build-windows:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o netmon-windows-amd64.exe ./cmd/netmon
	GOOS=windows GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o netmon-windows-arm64.exe ./cmd/netmon

# Everything buildable on this machine, into ./dist
dist: frontend build-windows
	mkdir -p dist
	mv netmon-windows-*.exe dist/
ifeq ($(shell uname -s),Darwin)
	CGO_ENABLED=1 $(GO) build -trimpath -ldflags "-s -w" -o dist/netmon-darwin-$(shell go env GOARCH) ./cmd/netmon
endif

vet:
	$(GO) vet ./...

vet-windows:
	GOOS=windows CGO_ENABLED=0 $(GO) vet ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race -count=1 ./...

bench:
	$(GO) test -run '^$$' -bench . -benchmem ./internal/storage ./internal/capture ./internal/pipeline ./internal/statistics

doctor: build-go
	./netmon doctor

clean:
	rm -rf netmon netmon.exe netmon-windows-*.exe dist
