#!/usr/bin/env bash
# Install the checked-in private IRC deployment as rootless user services.
set -euo pipefail

[[ $EUID -ne 0 ]] || { echo "Run this as your deployment user, without sudo." >&2; exit 1; }

if [[ ${1:-} == --stage-worker ]]; then
  [[ $# -eq 3 ]] || { echo "Usage: $0 --stage-worker LOCAL_ARTIFACT EXPECTED_SHA256" >&2; exit 64; }
  artifact=$2 digest=$3
  selector=${OVERNET_EXPERIMENT_IRC_WORKER_SELECTOR:-}
  releases=${OVERNET_EXPERIMENT_IRC_WORKER_RELEASES:-}
  status_file=${OVERNET_EXPERIMENT_IRC_WORKER_STATUS:-}
  [[ $selector == /* && $releases == /* && $status_file == /* && -d $releases && -f $artifact && $digest =~ ^[0-9a-f]{64}$ ]] || {
    echo "Configure the three absolute worker paths and supply a local file and expected SHA-256." >&2
    exit 64
  }
  selector_dir="$(dirname -- "$selector")"
  [[ -d $selector_dir && -d $(dirname -- "$status_file") && $status_file != "$selector" ]] || exit 64

  # The operator owns the staging directories. The running service must get
  # a read-only view of the selector/artifacts and a separate receipt path.
  exec {stage_lock}>"$selector_dir/.overnet-worker-stage.lock"
  flock -n "$stage_lock" || { echo "Another worker update is in progress." >&2; exit 75; }
  incoming="$(mktemp -- "$releases/.incoming.XXXXXXXX")"
  pending=
  trap 'rm -f -- "$incoming" "${pending:-}"' EXIT
  head -c 32769 -- "$artifact" >"$incoming"
  size="$(wc -c <"$incoming")"
  if ((size < 1 || size > 32768)); then
    echo "Worker artifact is outside the supported size." >&2
    exit 65
  fi
  actual="$(sha256sum <"$incoming")"
  if [[ ${actual%% *} != "$digest" ]]; then
    echo "Worker artifact digest does not match; the selector was not changed." >&2
    exit 65
  fi
  chmod 0444 -- "$incoming"
  mv -fT -- "$incoming" "$releases/$digest.pl"

  request="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  [[ $request =~ ^[0-9a-f]{32}$ ]] || exit 75
  pending="$(mktemp -- "$selector_dir/.desired.XXXXXXXX")"
  printf '%s %s\n' "$digest" "$request" >"$pending"
  chmod 0644 -- "$pending"
  mv -fT -- "$pending" "$selector"

  for ((attempt = 0; attempt < 150; attempt++)); do
    if [[ -f $status_file && ! -L $status_file ]]; then
      receipt="$(head -c 256 -- "$status_file")"
      if [[ $receipt == "$request $digest committed "* ]]; then
        printf 'Committed %s (request %s)\n' "$digest" "$request"
        exit 0
      fi
      if [[ $receipt == "$request $digest rejected "* ]]; then
        printf 'Rejected %s (request %s): %s\n' "$digest" "$request" "${receipt##* }" >&2
        exit 65
      fi
    fi
    sleep 0.1
  done
  printf 'No matching receipt for %s (request %s); result unknown.\n' "$digest" "$request" >&2
  exit 75
fi

[[ $# -eq 0 ]] || { echo "Usage: $0" >&2; exit 1; }

deploy_dir="$(cd "$(dirname "$0")" && pwd)"
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd"

systemctl --user show-environment >/dev/null
install -d "$unit_dir"
install -m 0644 "$deploy_dir"/stack/* "$unit_dir/"
systemctl --user daemon-reload
systemctl --user restart overnet-authority-relay.service
systemctl --user restart overnet-irc.service
echo "Services started. IRC is configured on 127.0.0.1:6667."
