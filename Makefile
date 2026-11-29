VERSION ?= $(shell git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//')
DEB_ARCH := $(shell dpkg --print-architecture 2>/dev/null)

DEB_VERSION := $(or $(VERSION),0.1.0)
LDFLAGS := -s -w -X main.version=$(or $(VERSION),dev)

.PHONY: build test vet check deb install install-client clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o credentials ./cmd/credentials
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o credentials-client ./cmd/credentials-client

test:
	go test -race -count=1 ./...

vet:
	gofmt -l . | (! grep .) || (echo "run gofmt -w ." && false)
	go vet ./...

check: vet test

deb:
	VERSION=$(VERSION) packaging/build-deb.sh

# Server and client.
install: deb
	sudo apt install ./dist/credentials_$(DEB_VERSION)_$(DEB_ARCH).deb ./dist/credentials-client_$(DEB_VERSION)_$(DEB_ARCH).deb

# Client only, for machines without the server.
install-client: deb
	sudo apt install ./dist/credentials-client_$(DEB_VERSION)_$(DEB_ARCH).deb

clean:
	rm -rf credentials credentials-client dist
