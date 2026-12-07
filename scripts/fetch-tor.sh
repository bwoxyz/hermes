#!/bin/sh
# Downloads the Tor Expert Bundle and checks its signature. Leaves the archive in <dir>.
set -eu

VERSION="${TOR_BUNDLE_VERSION:?set TOR_BUNDLE_VERSION, e.g. 16.0.3}"
# Tor Browser Developers signing key, https://support.torproject.org/tbb/how-to-verify-signature/
FINGERPRINT=EF6E286DDA85EA2A4BA7DE684E2C6E8793298290

die() { echo "fetch-tor: $1" >&2; exit 1; }

[ $# -eq 2 ] || die "usage: $0 <windows-x86_64|macos-aarch64|macos-x86_64> <dir>"
platform=$1
dest=$2
name="tor-expert-bundle-$platform-$VERSION.tar.gz"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch() {
	curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
		--output "$2" "$1"
}

# releases move from dist to the archive once a newer one is out
got=
for base in \
	"https://dist.torproject.org/torbrowser/$VERSION" \
	"https://archive.torproject.org/tor-package-archive/torbrowser/$VERSION"; do
	if fetch "$base/$name" "$work/$name" && fetch "$base/$name.asc" "$work/$name.asc"; then
		got=1
		break
	fi
done
[ -n "$got" ] || die "cannot download $name"

# gpg may fetch whatever key the directory offers; only FINGERPRINT is exported and trusted
GNUPGHOME="$work/gnupg"
export GNUPGHOME
mkdir -m 700 "$GNUPGHOME"
gpg --quiet --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org \
	>/dev/null 2>&1 || die "cannot fetch the signing key"
gpg --quiet --output "$work/tor.keyring" --export "0x$FINGERPRINT"
[ -s "$work/tor.keyring" ] || die "the fetched key is not $FINGERPRINT"
gpgv --keyring "$work/tor.keyring" "$work/$name.asc" "$work/$name" \
	|| die "signature check failed"

mkdir -p "$dest"
mv "$work/$name" "$dest/tor.tar.gz"
echo "fetch-tor: $name verified"
