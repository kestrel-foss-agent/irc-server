#!/usr/bin/env bash
# Private test helper. Invoke only on a disposable rootless systemd runner.
set -euo pipefail
action=${1:?action}
root=${2:?fixture directory}
[[ $EUID -ne 0 && $root =~ ^/[-./a-zA-Z0-9_]+$ && -d $root ]]
tag="overnet-handoff-$(basename "$root" | tr '[:upper:]_' '[:lower:]-')"
[[ $tag =~ ^[a-z0-9-]+$ ]]
irc="$tag-irc"
relay="$tag-relay"
net="$tag-net"
units="${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd"
log="${OVERNET_QUADLET_EVIDENCE_DIR:?}"
mkdir -p "$log"
uid="$(id -u)"
gid="$(id -g)"

preflight() {
  local installed cgroup
  installed="$(podman version --format '{{.Client.Version}}')"
  [[ "$(printf '%s\n' 4.9.0 "$installed" | sort -V | head -1)" == 4.9.0 ]]
  [[ "$(podman info --format '{{.Host.Security.Rootless}}')" == true ]]
  cgroup="$(podman info --format '{{.Host.CgroupsVersion}}')"
  [[ $cgroup == v2 ]]
  systemctl --user show-environment >/dev/null
  printf 'podman=%s rootless=true cgroup=%s\n' "$installed" "$cgroup" >"$log/capabilities"
}

generator_check() {
  local generator
  for generator in /usr/libexec/podman/quadlet /usr/lib/systemd/system-generators/podman-system-generator /usr/lib/systemd/user-generators/podman-user-generator; do
    [[ -x $generator ]] && break
  done
  [[ -x $generator ]]
  mkdir -p "$root/unit-check"
  cp "$units/$net.network" "$root/unit-check/"
  cp "$units/$relay.container" "$root/unit-check/"
  [[ ! -f $units/$irc.container ]] || cp "$units/$irc.container" "$root/unit-check/"
  QUADLET_UNIT_DIRS="$root/unit-check" "$generator" -dryrun -user >"$log/quadlet-generated" 2>&1
  grep -Fq -- "$relay" "$log/quadlet-generated"
  if [[ -f $units/$irc.container ]]; then
    grep -Fq -- 'OVERNET_EXPERIMENT_IRC_WORKER_STATUS=/state/worker-status' "$log/quadlet-generated"
    grep -Fq -- '127.0.0.1:' "$log/quadlet-generated"
    grep -Fq -- '/worker:ro' "$log/quadlet-generated"
  fi
}

case "$action" in
  start-relay)
    preflight
    port=${3:?port}; snapshot=${4:?synthetic snapshot pubkey}
    [[ $port =~ ^[1-9][0-9]{3,4}$ && $snapshot =~ ^[0-9a-f]{64}$ ]]
    relay_image=${OVERNET_QUADLET_RELAY_IMAGE_ID:?}
    [[ $relay_image =~ ^sha256:[0-9a-f]{64}$ ]]
    mkdir -p "$units" "$root/relay"
    [[ ! -e $units/$relay.container && ! -e $units/$net.network ]]
    cat >"$units/$net.network" <<EOF
[Network]
NetworkName=$net
EOF
    cat >"$units/$relay.container" <<EOF
[Container]
ContainerName=$relay
Image=$relay_image
Pull=never
UserNS=keep-id
User=$uid
Group=$gid
Network=$net.network
PublishPort=127.0.0.1:$port:7448
Volume=$root/relay:/state:rw
NoNewPrivileges=true
DropCapability=all
Exec=authority --host 0.0.0.0 --port 7448 --relay-url ws://$relay:7448 --grant-kind 14142 --snapshot-pubkey $snapshot --store-file /state/relay-store.json --health-file /state/health.json
[Service]
TimeoutStartSec=20
TimeoutStopSec=5
EOF
    generator_check
    systemctl --user daemon-reload
    timeout 25 systemctl --user start "$relay.service"
    printf 'ws://%s:7448\n' "$relay"
    ;;
  start-irc)
    port=${3:?port}; snapshot=${4:?synthetic snapshot pubkey}
    [[ $port =~ ^[1-9][0-9]{3,4}$ && $snapshot =~ ^[0-9a-f]{64}$ ]]
    irc_image=${OVERNET_QUADLET_IRC_IMAGE_ID:?}
    [[ $irc_image =~ ^sha256:[0-9a-f]{64}$ ]]
    [[ ! -e $units/$irc.container ]]
    cat >"$units/$irc.container" <<EOF
[Unit]
Wants=$relay.service
After=$relay.service
[Container]
ContainerName=$irc
Image=$irc_image
Pull=never
UserNS=keep-id
User=$uid
Group=$gid
Network=$net.network
PublishPort=127.0.0.1:$port:6667
Volume=$root/tls:/tls:ro
Volume=$root/worker:/worker:ro
Volume=$root/state:/state:rw
Environment=OVERNET_EXPERIMENT_IRC_WORKER_SELECTOR=/worker/desired
Environment=OVERNET_EXPERIMENT_IRC_WORKER_RELEASES=/worker
Environment=OVERNET_EXPERIMENT_IRC_WORKER_STATUS=/state/worker-status
NoNewPrivileges=true
DropCapability=all
Exec=--listen-host 0.0.0.0 --listen-port 6667 --health-file /state/health --signing-key-file /state/signing.pem --tls --tls-cert-chain-file /tls/cert.pem --tls-private-key-file /tls/key.pem --group-host groups.example.test --channel-group "#room=room" --snapshot-pubkey $snapshot --authority-relay-url ws://$relay:7448 --authority-relay-poll-interval-ms 50 --authority-relay-query-timeout-ms 1000
[Service]
TimeoutStartSec=20
TimeoutStopSec=5
EOF
    generator_check
    systemctl --user daemon-reload
    timeout 25 systemctl --user start "$irc.service"
    ;;
  identity)
    systemctl --user is-active --quiet "$irc.service" "$relay.service"
    for binding in "$(podman port "$irc" 6667/tcp)" "$(podman port "$relay" 7448/tcp)"; do
      [[ $binding =~ ^127\.0\.0\.1:[1-9][0-9]{3,4}$ ]]
    done
    observed_irc="$(podman inspect --format '{{.Image}}' "$irc")"
    observed_relay="$(podman inspect --format '{{.Image}}' "$relay")"
    [[ sha256:${observed_irc#sha256:} == "$OVERNET_QUADLET_IRC_IMAGE_ID" ]]
    [[ sha256:${observed_relay#sha256:} == "$OVERNET_QUADLET_RELAY_IMAGE_ID" ]]
    podman inspect --format '{{.Id}} {{.State.Pid}} {{.State.Running}}' "$irc" "$relay"
    ;;
  freeze) timeout 5 podman pause "$irc" ;;
  thaw) timeout 5 podman unpause "$irc" ;;
  cleanup)
    set +e
    timeout 5 podman unpause "$irc" >/dev/null 2>&1
    systemctl --user status -n 25 "$irc.service" "$relay.service" >"$log/systemd-status" 2>&1
    journalctl --user --no-pager -n 100 -u "$irc.service" -u "$relay.service" >"$log/journal" 2>&1
    podman logs --tail 100 "$irc" >"$log/irc-container" 2>&1
    podman logs --tail 100 "$relay" >"$log/relay-container" 2>&1
    podman inspect --format '{{.Id}} {{.State.Pid}} {{.State.Running}} {{.Mounts}}' "$irc" "$relay" >"$log/container-identity" 2>&1
    if [[ -f $root/state/worker-status ]]; then head -c 512 "$root/state/worker-status" >"$log/last-receipt"; fi
    timeout 15 systemctl --user stop "$irc.service" "$relay.service"
    rm -f -- "$units/$irc.container" "$units/$relay.container" "$units/$net.network"
    systemctl --user daemon-reload
    podman network rm "$net" >/dev/null 2>&1
    exit 0
    ;;
  *) exit 64 ;;
esac
