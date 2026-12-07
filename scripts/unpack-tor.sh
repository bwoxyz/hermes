#!/bin/sh
# Unpacks a verified Tor Expert Bundle into gui/tor-bundle, the folder the installer ships.
set -eu

die() { echo "unpack-tor: $1" >&2; exit 1; }

[ $# -eq 1 ] || die "usage: $0 <tor.tar.gz>"
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

tar -xzf "$1" -C "$work"
[ -f "$work/tor/tor" ] || [ -f "$work/tor/tor.exe" ] || die "no tor binary in the archive"
# hermes publishes without bridges, so the transports would only add size
rm -rf "$work/tor/pluggable_transports"
rm -rf "$root/gui/tor-bundle"
mv "$work/tor" "$root/gui/tor-bundle"
ls -l "$root/gui/tor-bundle"
