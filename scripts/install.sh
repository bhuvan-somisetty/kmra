#!/usr/bin/env bash
set -e

REPO="bhuvan-somisetty/kmra"
VERSION=$(curl -s "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/')

if [ -z "$VERSION" ]; then
  VERSION="v1.0.0"
fi

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)

if [ "$ARCH" = "x86_64" ]; then
  ARCH="amd64"
elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
  ARCH="arm64"
fi

TARBALL="kmra_${VERSION#v}_${OS}_${ARCH}.tar.gz"
URL="https://github.com/${REPO}/releases/download/${VERSION}/${TARBALL}"

echo "Downloading kmra ${VERSION} for ${OS}/${ARCH}..."
curl -sL "$URL" -o "$TARBALL"

tar -xzf "$TARBALL" kmra
chmod +x kmra

sudo mv kmra /usr/local/bin/
rm -f "$TARBALL"

echo "kmra installed successfully to /usr/local/bin/kmra!"
kmra version
