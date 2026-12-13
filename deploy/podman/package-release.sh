#!/usr/bin/env bash
# Assemble the exact private stack for a named GitHub release.
set -euo pipefail
fail() { printf 'package-release: %s\n' "$*" >&2; exit 1; }
[[ $# -eq 6 ]] || fail "Usage: $0 TAG IRC_SHA RELAY_SHA IRC_DIGEST RELAY_DIGEST OUTPUT_DIR"
tag=$1 irc_sha=$2 relay_sha=$3 irc_digest=$4 relay_digest=$5 out=$6
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9]+([.-][a-zA-Z0-9]+)*)?$ ]] || fail 'Expected a version tag such as v1.2.3.'
for sha in "$irc_sha" "$relay_sha"; do
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || fail 'Expected full source commit SHAs.'
done
for digest in "$irc_digest" "$relay_digest"; do
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail 'Expected SHA-256 registry digests, not tags.'
done
irc_image="quay.io/overnet/irc@$irc_digest"
relay_image="quay.io/overnet/relay@$relay_digest"
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p -- "$out" "$tmp/stack"
out="$(cd "$out" && pwd)"
asset=overnet-irc-"$tag"-linux-amd64.tar.gz
cp "$here"/{install.sh,quadlet-check.sh,overnet-irc.container,overnet-irc.volume} "$tmp/"
cp "$here"/stack/* "$tmp/stack/"
sed -i "s|^Image=.*|Image=$irc_image|" "$tmp/stack/overnet-irc.container"
sed -i "s|^Image=.*|Image=$relay_image|" "$tmp/stack/overnet-authority-relay.container"
cat > "$tmp/release.txt" <<META
Release: $tag
Platform: linux/amd64
IRC source: https://github.com/overnet-project/irc-server/commit/$irc_sha
IRC image: $irc_image
Relay source: https://github.com/overnet-project/overnet-perl/commit/$relay_sha
Relay image: $relay_image
META
tar --sort=name --format=ustar --mtime=@0 --owner=0 --group=0 --numeric-owner \
  -C "$tmp" -cf - install.sh quadlet-check.sh overnet-irc.container overnet-irc.volume release.txt stack \
  | gzip -n > "$out/$asset"
sum="$(sha256sum "$out/$asset")"; sum="${sum%% *}"
# Print an operator command with an expected hash, not an unchecked remote
# checksum file. GitHub release notes are the trust anchor for the command.
{
  printf 'bash -s <<\x27OVERNET_INSTALL\x27\n'
  printf 'url=%q\n' "https://github.com/overnet-project/irc-server/releases/download/$tag/$asset"
  printf 'expected=%q\n' "$sum"
  cat "$here/install-from-release.sh"
  printf 'OVERNET_INSTALL\n'
} > "$out/install-command.txt"
cp "$tmp/release.txt" "$out/release.txt"
