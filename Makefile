VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME)

# sing-box build tags. with_acme is intentionally NOT enabled: cbnode manages
# ACME certificates itself via certmagic (internal/cert) and feeds PEM to the
# kernels, so sing-box's built-in ACME stack is unused.
BUILD_TAGS := with_quic with_utls with_wireguard with_clash_api

.PHONY: build clean test install build-linux build-linux-arm64 build-all

# Build for current platform
build:
	go build -ldflags "$(LDFLAGS)" -tags "$(BUILD_TAGS)" -o cbnode ./cmd/cbnode

# Build for Linux amd64
build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -tags "$(BUILD_TAGS)" -o cbnode-linux-amd64 ./cmd/cbnode

# Build for Linux arm64
build-linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -tags "$(BUILD_TAGS)" -o cbnode-linux-arm64 ./cmd/cbnode

# Build all platforms
build-all: build-linux build-linux-arm64

# Run tests
test:
	go test -v -race -count=1 ./internal/... ./cmd/...

# Clean build artifacts
clean:
	rm -f cbnode cbnode-linux-*

# Install to system (single machine mode)
install: build
	sudo cp cbnode /usr/local/bin/
	sudo mkdir -p /etc/cbnode
	@if [ ! -f /etc/cbnode/config.yml ]; then \
		sudo cp config.yml.example /etc/cbnode/config.yml; \
		echo "Config copied to /etc/cbnode/config.yml - please edit it"; \
	fi
