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

# Cap each blocking operation at the earlier of its own limit and the
# service deadline. Return timeout's status even when the budget is exhausted.
within_deadline() {
  local deadline="$1" limit="$2" remaining
  shift 2
  remaining=$(( deadline - SECONDS ))
  (( remaining > 0 )) || return 124
  if (( limit < remaining )); then remaining=$limit; fi
  timeout --kill-after=1s "${remaining}s" "$@"
}

container_for_unit() {
  local deadline="$1" unit="$2"
  within_deadline "$deadline" 5 podman ps --no-trunc \
    --filter "label=org.overnet.systemd-unit=$unit" --format '{{.ID}}'
}

restart_and_wait() {
  local unit="$1.service" deadline state cid status
  deadline=$(( SECONDS + 60 ))
  if within_deadline "$deadline" 60 systemctl --user restart "$unit"; then
    :
  else
    status=$?
    case "$status" in
      124|137) service_error "$unit" 'restart did not finish within 60 seconds (systemd may still be processing the job)';;
      *) service_error "$unit" 'did not start';;
    esac
  fi
  # Probe the live listener inside the container. A ready file in the
  # persistent volume could have been written by a previous run.
  while (( SECONDS < deadline )); do
    state="$(within_deadline "$deadline" 5 systemctl --user show -p ActiveState --value "$unit")" || state=
    if [[ "$state" == failed ]]; then
      service_error "$unit" 'failed before becoming ready'
    fi
    # A full ID also rejects an empty or ambiguous (multiline) result.
    if cid="$(container_for_unit "$deadline" "$unit")" \
      && [[ "$cid" =~ ^[0-9a-f]{64}$ ]] \
      && within_deadline "$deadline" 5 podman healthcheck run "$cid" >/dev/null 2>&1 \
      && within_deadline "$deadline" 5 systemctl --user is-active --quiet "$unit" \
      && [[ "$(container_for_unit "$deadline" "$unit")" == "$cid" ]] \
      && (( SECONDS < deadline )); then
      ready_container="$cid"
      printf '%s is ready.\n' "$unit"
      return
    fi
    if (( SECONDS < deadline )); then sleep 1; fi
  done
  service_error "$unit" 'did not become ready within 60 seconds (including restart)'
}

install -d "$unit_dir"
install -m 0644 "$deploy_dir"/stack/* "$unit_dir/"
systemctl --user daemon-reload
restart_and_wait "$relay"
restart_and_wait "$irc"
echo 'IRC published port (default 127.0.0.1:6667):'
timeout --kill-after=1s 5s podman port "$ready_container" \
  || service_error "$irc.service" 'could not report the published port for the ready container'
