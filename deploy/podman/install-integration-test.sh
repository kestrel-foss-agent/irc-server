#!/usr/bin/env bash
# Test the unmodified installer on a disposable GitHub-hosted runner.
set -euo pipefail
[[ "${RUNNER_ENVIRONMENT:-}" == github-hosted && $EUID -ne 0 ]] || {
  echo 'Use a disposable GitHub-hosted runner for the installed-stack test.' >&2
  exit 1
}
[[ $# -eq 2 ]] || { echo "Usage: $0 IRC_IMAGE RELAY_IMAGE" >&2; exit 1; }
here="$(cd "$(dirname "$0")" && pwd)"
unset XDG_CONFIG_HOME
units="$HOME/.config/containers/systemd"
relay=overnet-authority-relay
irc=overnet-irc
renamed_irc=overnet-irc-install-test
relay_image=quay.io/overnet/relay:main
irc_image=localhost/overnet-irc:latest

test ! -e "$units"
for name in "$irc" "$renamed_irc" "$relay"; do
  if podman container exists "$name"; then echo "Existing container: $name" >&2; exit 1; fi
done
for image in "$irc_image" "$relay_image"; do
  if podman image exists "$image"; then echo "Existing install tag: $image" >&2; exit 1; fi
done
for volume in overnet-authority-relay-store overnet-irc-state; do
  if podman volume exists "$volume"; then echo "Existing volume: $volume" >&2; exit 1; fi
done

output="$(mktemp)"
cleanup() {
  local status=$?
  if (( status != 0 )); then
    cat "$output" >&2
    journalctl --user -u "$irc.service" -u "$relay.service" -n 80 --no-pager >&2 || true
  fi
  systemctl --user stop "$irc.service" "$relay.service" >/dev/null 2>&1 || true
  rm -f "$output"
}
trap cleanup EXIT

podman tag "$1" "$irc_image"
if "$here/install.sh" >"$output" 2>&1; then
  echo 'Installer unexpectedly succeeded without the relay image.' >&2
  exit 1
fi
grep -Fq "Image $relay_image is missing" "$output"
test ! -e "$units"
if systemctl --user is-active --quiet "$relay.service"; then exit 1; fi
echo 'install-integration: missing image failed without installing units'

podman tag "$2" "$relay_image"
"$here/install.sh"
systemctl --user is-active --quiet "$relay.service"
systemctl --user is-active --quiet "$irc.service"
test "$(podman port "$irc" 6667/tcp)" = '127.0.0.1:6667'
test -z "$(podman port "$relay")"

# Publish a conventional test session through IRC, then compare the real
# test relay store and IRC key without printing either file.
podman exec "$irc" perl /opt/overnet/irc-server/deploy/podman/integration-client.pl \
  127.0.0.1 6667 irc.overnet.local overnet 'ws://overnet-authority-relay:7448'
store=/var/lib/overnet/authority-relay/store.json
podman exec "$relay" perl -pe 1 -- "$store" >"$output"
grep -Fq '"kind":14142' "$output"
file_digest() {
  podman exec "$1" perl -pe 1 -- "$2" | sha256sum
}
key=/var/lib/overnet/irc/signing-key.pem
key_before="$(file_digest "$irc" "$key")"
store_before="$(file_digest "$relay" "$store")"
mkdir -p "$units/$irc.container.d"
printf '[Container]\nContainerName=%s\n[Service]\nEnvironment=OVERNET_INSTALL_TEST=retained\n' \
  "$renamed_irc" >"$units/$irc.container.d/90-install-test.conf"

"$here/install.sh" >"$output" 2>&1
grep -Fq '6667/tcp -> 127.0.0.1:6667' "$output"
test "$(podman port "$renamed_irc" 6667/tcp)" = '127.0.0.1:6667'
if podman container exists "$irc"; then exit 1; fi
test "$(file_digest "$renamed_irc" "$key")" = "$key_before"
test "$(file_digest "$relay" "$store")" = "$store_before"
grep -Fxq "ContainerName=$renamed_irc" "$units/$irc.container.d/90-install-test.conf"
grep -Fxq 'Environment=OVERNET_INSTALL_TEST=retained' "$units/$irc.container.d/90-install-test.conf"
echo 'install-integration: PASS (loopback, relay, persisted state, renamed IRC container)'
