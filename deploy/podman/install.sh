#!/usr/bin/env bash
# Install the checked-in private IRC deployment as rootless user services.
set -euo pipefail

fail() { printf 'install: %s\n' "$*" >&2; exit 1; }

[[ $# -eq 0 ]] || fail "Usage: $0"
[[ $EUID -ne 0 ]] || fail 'Run this as your deployment user, without sudo.'

deploy_dir="$(cd "$(dirname "$0")" && pwd)"
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd"
relay=overnet-authority-relay
irc=overnet-irc

for command in podman systemctl timeout; do
  command -v "$command" >/dev/null || fail "Required command not found: $command"
done

if ! systemctl --user show-environment >/dev/null; then
  printf 'install: Cannot reach the systemd user manager for %s.\n' "$(id -un)" >&2
  printf 'Log in as that user directly, or from a root shell run:\n' >&2
  printf '  loginctl enable-linger %s\n  machinectl shell %s@.host\n' "$(id -un)" "$(id -un)" >&2
  exit 1
fi

# Pull=never makes a missing local image a persistent startup failure. Check
# the deployment user's store before replacing any of the installed units.
check_image() {
  local image="$1" hint="$2" status
  if podman image exists "$image"; then return 0; else status=$?; fi
  if [[ "$status" -eq 1 ]]; then
    printf "install: Image %s is missing from this user's Podman store.\n%s\n" "$image" "$hint" >&2
  else
    printf 'install: Could not check the local Podman store for %s (exit %s).\n' "$image" "$status" >&2
  fi
  return 1
}

relay_image="$(sed -n 's/^Image=//p' "$deploy_dir/stack/$relay.container")"
irc_image="$(sed -n 's/^Image=//p' "$deploy_dir/stack/$irc.container")"
[[ -n "$relay_image" && -n "$irc_image" ]] || fail 'Packaged Quadlet files must declare both images.'
images_ok=1
check_image "$relay_image" "Pull it as this user: podman pull $relay_image" || images_ok=0
check_image "$irc_image" "Build it as this user from the workspace: podman build -f irc-server/deploy/podman/Containerfile -t $irc_image ." || images_ok=0
[[ "$images_ok" -eq 1 ]] || exit 1

if ! quadlet_output="$("$deploy_dir/quadlet-check.sh" 2>&1)"; then
  printf '%s\n' "$quadlet_output" >&2
  fail 'The packaged Quadlet files could not be generated. No units were installed.'
fi

service_error() {
  local unit="$1" reason="$2"
  printf 'install: %s %s. For details: journalctl --user -u %s -n 80 --no-pager\n' \
    "$unit" "$reason" "$unit" >&2
  exit 1
}

restart_and_wait() {
  local name="$1" unit="$1.service" deadline
  systemctl --user restart "$unit" || service_error "$unit" 'did not start'
  deadline=$(( SECONDS + 60 ))
  # Probe the live listener inside the container. A ready file in the
  # persistent volume could have been written by a previous run.
  while (( SECONDS < deadline )); do
    if [[ "$(systemctl --user show -p ActiveState --value "$unit")" == failed ]]; then
      service_error "$unit" 'failed before becoming ready'
    fi
    if timeout 5s podman healthcheck run "$name" >/dev/null 2>&1 \
      && systemctl --user is-active --quiet "$unit"; then
      printf '%s is ready.\n' "$unit"
      return
    fi
    sleep 1
  done
  service_error "$unit" 'did not become ready within 60 seconds'
}

install -d "$unit_dir"
install -m 0644 "$deploy_dir"/stack/* "$unit_dir/"
systemctl --user daemon-reload
restart_and_wait "$relay"
restart_and_wait "$irc"
echo 'IRC published port (default 127.0.0.1:6667):'
podman port "$irc"
