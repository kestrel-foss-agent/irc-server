#!/usr/bin/env bash
# Install the checked-in private IRC deployment as rootless user services.
set -euo pipefail

[[ $EUID -ne 0 ]] || { echo "Run this as your deployment user, without sudo." >&2; exit 1; }

worker_receipt() {
  local status_file=$1 digest=$2 request=$3 receipt
  [[ -f $status_file && ! -L $status_file ]] || return 75
  receipt="$(head -c 256 -- "$status_file")" || return 75
  if [[ $receipt == "$request $digest committed "* ]]; then
    printf 'Committed %s (request %s)\n' "$digest" "$request"
    return 0
  fi
  if [[ $receipt == "$request $digest rejected "* ]]; then
    printf 'Rejected %s (request %s): %s\n' "$digest" "$request" "${receipt##* }" >&2
    return 65
  fi
  return 75
}

if [[ ${1:-} == --worker-status ]]; then
  [[ $# -eq 3 && $2 =~ ^[0-9a-f]{64}$ && $3 =~ ^[0-9a-f]{32}$ ]] || {
    echo "Usage: $0 --worker-status EXPECTED_SHA256 REQUEST_ID" >&2; exit 64
  }
  status_file=${OVERNET_EXPERIMENT_IRC_WORKER_STATUS:-}
  [[ $status_file == /* ]] || exit 64
  outcome=0
  worker_receipt "$status_file" "$2" "$3" || outcome=$?
  if [[ $outcome -eq 75 ]]; then
    printf 'No matching receipt for %s (request %s); result unknown.\n' "$2" "$3" >&2
  fi
  exit "$outcome"
fi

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
  clock_fields="$(perl -MTime::HiRes=CLOCK_MONOTONIC,clock_gettime -MErrno=ENOENT -e '
    my $ns = readlink "/proc/self/ns/time";
    my $unsupported = !defined($ns) && $! == ENOENT && defined(readlink "/proc/self/ns/pid");
    my ($id) = $unsupported ? "0" : ($ns // "") =~ /\Atime:\[([1-9][0-9]{0,14})\]\z/;
    die "Cannot identify Linux time namespace\n" unless defined $id;
    printf "%.0f %s", int(clock_gettime(CLOCK_MONOTONIC) * 1000) + 15000, $id;
  ')" || exit 75
  printf '%s %s %s\n' "$digest" "$request" "$clock_fields" >"$pending"
  chmod 0644 -- "$pending"
  mv -fT -- "$pending" "$selector"

  for ((attempt = 0; attempt < 150; attempt++)); do
    outcome=0
    worker_receipt "$status_file" "$digest" "$request" || outcome=$?
    [[ $outcome -eq 75 ]] || exit "$outcome"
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
