#!/bin/sh
# Builds two packages:
#   dist/credentials_<version>_<arch>.deb         server (service, admin tools)
#   dist/credentials-client_<version>_<arch>.deb  command line client only
# The server package depends on the client one.
# Usage: VERSION=1.2.0 ARCH=amd64 packaging/build-deb.sh
set -eu
umask 022
cd "$(dirname "$0")/.."

VERSION=${VERSION:-$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//' || true)}
VERSION=${VERSION:-0.1.0}
ARCH=${ARCH:-$(dpkg --print-architecture)}
MAINTAINER=${MAINTAINER:-"$(git config user.name 2>/dev/null || echo credentials) <$(git config user.email 2>/dev/null || echo root@localhost)>"}

case "$VERSION" in
[0-9]*) ;;
*) echo "invalid version: $VERSION (must start with a digit)" >&2; exit 1 ;;
esac

case "$ARCH" in
amd64 | arm64 | riscv64) GOARCH=$ARCH ;;
armhf) GOARCH=arm; export GOARM=7 ;;
i386) GOARCH=386 ;;
*) echo "unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

SERVER=dist/credentials_${VERSION}_${ARCH}
CLIENT=dist/credentials-client_${VERSION}_${ARCH}
rm -rf "$SERVER" "$SERVER.deb" "$CLIENT" "$CLIENT.deb"
mkdir -p "$SERVER/DEBIAN" "$CLIENT/DEBIAN"

echo "==> testing"
go test -count=1 ./...

# build <package dir> <binary name>
build() {
	CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go build -trimpath -buildvcs=false \
		-ldflags "-s -w -X main.version=$VERSION" -o "$1/usr/bin/$2" "./cmd/$2"
}

# control <template> <package dir>
control() {
	sed -e "s|@VERSION@|$VERSION|g" -e "s|@ARCH@|$ARCH|" -e "s|@MAINTAINER@|$MAINTAINER|" \
		"$1" >"$2/DEBIAN/control"
	echo "Installed-Size: $(du -sk --exclude=DEBIAN "$2" | cut -f1)" >>"$2/DEBIAN/control"
}

echo "==> building $VERSION ($ARCH)"

# Client.
build "$CLIENT" credentials-client
install -D -m 0755 contrib/credentials-curl "$CLIENT/usr/share/doc/credentials-client/examples/credentials-curl"
install -D -m 0644 README.md "$CLIENT/usr/share/doc/credentials-client/README.md"
install -D -m 0644 LICENSE "$CLIENT/usr/share/doc/credentials-client/copyright"
control packaging/debian/client.control.in "$CLIENT"

# Server.
build "$SERVER" credentials
install -D -m 0644 packaging/credentials.service "$SERVER/usr/lib/systemd/system/credentials.service"
install -D -m 0644 packaging/sysusers.conf "$SERVER/usr/lib/sysusers.d/credentials.conf"
install -D -m 0755 packaging/encrypt-passphrase "$SERVER/usr/lib/credentials/encrypt-passphrase"
install -D -m 0755 packaging/credentials-passphrase "$SERVER/usr/sbin/credentials-passphrase"
install -D -m 0755 packaging/credentials-admin-reset "$SERVER/usr/sbin/credentials-admin-reset"
install -D -m 0644 packaging/config.toml "$SERVER/etc/credentials/config.toml"
install -D -m 0644 README.md "$SERVER/usr/share/doc/credentials/README.md"
install -D -m 0644 LICENSE "$SERVER/usr/share/doc/credentials/copyright"
control packaging/debian/control.in "$SERVER"
install -m 0644 packaging/debian/conffiles packaging/debian/templates "$SERVER/DEBIAN/"
install -m 0755 packaging/debian/config packaging/debian/postinst \
	packaging/debian/prerm packaging/debian/postrm "$SERVER/DEBIAN/"

for pkg in "$CLIENT" "$SERVER"; do
	dpkg-deb --root-owner-group -Zxz --build "$pkg" "$pkg.deb" >/dev/null
	rm -rf "$pkg"
	echo "==> $pkg.deb"
done
