#!/bin/sh
# Builds two packages:
#   dist/rvault-server_<version>_<arch>.deb  server: rvaultd, service, admin tools
#   dist/rvault_<version>_<arch>.deb         command line client only
# The server package depends on the client one.
# Usage: VERSION=1.2.0 ARCH=amd64 packaging/build-deb.sh
set -eu
umask 022
cd "$(dirname "$0")/.."

VERSION=${VERSION:-$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//' || true)}
VERSION=${VERSION:-0.1.0}
ARCH=${ARCH:-$(dpkg --print-architecture)}
MAINTAINER=${MAINTAINER:-"$(git config user.name 2>/dev/null || echo rvault) <$(git config user.email 2>/dev/null || echo root@localhost)>"}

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

SERVER=dist/rvault-server_${VERSION}_${ARCH}
CLIENT=dist/rvault_${VERSION}_${ARCH}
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
build "$CLIENT" rvault
install -D -m 0755 contrib/rvault-curl "$CLIENT/usr/share/doc/rvault/examples/rvault-curl"
install -D -m 0644 README.md "$CLIENT/usr/share/doc/rvault/README.md"
install -D -m 0644 LICENSE "$CLIENT/usr/share/doc/rvault/copyright"
control packaging/debian/client.control.in "$CLIENT"

# Server.
build "$SERVER" rvaultd
install -D -m 0644 packaging/rvaultd.service "$SERVER/usr/lib/systemd/system/rvaultd.service"
install -D -m 0644 packaging/sysusers.conf "$SERVER/usr/lib/sysusers.d/rvault.conf"
install -D -m 0755 packaging/encrypt-passphrase "$SERVER/usr/lib/rvault/encrypt-passphrase"
install -D -m 0755 packaging/rvault-passphrase "$SERVER/usr/sbin/rvault-passphrase"
install -D -m 0755 packaging/rvault-admin-reset "$SERVER/usr/sbin/rvault-admin-reset"
install -D -m 0644 packaging/config.toml "$SERVER/etc/rvault/config.toml"
install -D -m 0644 README.md "$SERVER/usr/share/doc/rvault-server/README.md"
install -D -m 0644 LICENSE "$SERVER/usr/share/doc/rvault-server/copyright"
control packaging/debian/server.control.in "$SERVER"
install -m 0644 packaging/debian/conffiles packaging/debian/templates "$SERVER/DEBIAN/"
install -m 0755 packaging/debian/config packaging/debian/postinst \
	packaging/debian/prerm packaging/debian/postrm "$SERVER/DEBIAN/"

for pkg in "$CLIENT" "$SERVER"; do
	dpkg-deb --root-owner-group -Zxz --build "$pkg" "$pkg.deb" >/dev/null
	rm -rf "$pkg"
	echo "==> $pkg.deb"
done
