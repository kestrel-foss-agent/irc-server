#!/usr/bin/env bash
# Fast installer regression checks. All service and container commands are fakes.
set -euo pipefail
[[ $EUID -ne 0 ]] || { echo 'Run the installer test unprivileged.' >&2; exit 1; }
here="$(cd "$(dirname "$0")" && pwd)"
fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture/bin" "$fixture/fixture/stack"
cp "$here/install.sh" "$fixture/fixture/"
cp "$here"/stack/* "$fixture/fixture/stack/"
export XDG_CONFIG_HOME="$fixture/config with spaces" TRACE="$fixture/trace"
export PATH="$fixture/bin:$PATH"
export RELAY_CID IRC_CID
printf -v RELAY_CID "%064d" 1
printf -v IRC_CID "%064d" 2
unit_dir="$XDG_CONFIG_HOME/containers/systemd"

cat >"$fixture/bin/systemctl" <<'SH'
#!/usr/bin/env bash
echo "systemctl $*" >>"$TRACE"
case "$*" in
  '--user show-environment') [[ "${TEST_BUS:-ok}" == ok ]];;
  '--user restart overnet-authority-relay.service')
    case "${TEST_RELAY_RESTART:-ok}" in
      bad) exit 1;;
      stalled) exec sleep 30;;
    esac;;
  '--user show -p ActiveState --value overnet-authority-relay.service') echo "${TEST_RELAY_STATE:-active}";;
esac
SH
cat >"$fixture/bin/podman" <<'SH'
#!/usr/bin/env bash
echo "podman $*" >>"$TRACE"
case "$*" in
  'image exists quay.io/overnet/relay:main') exit "${TEST_RELAY_IMAGE:-0}";;
  'image exists localhost/overnet-irc:latest') exit "${TEST_IRC_IMAGE:-0}";;
  'ps --no-trunc --filter label=org.overnet.systemd-unit=overnet-authority-relay.service --format {{.ID}}')
    if [[ "${TEST_EXTRA_CONTAINER:-0}" == 1 && ! -e "$TRACE.ambiguous" ]]; then
      : >"$TRACE.ambiguous"
      printf '%s\n%s\n' "$RELAY_CID" "$IRC_CID"
    else
      printf '%s\n' "$RELAY_CID"
    fi;;
  'ps --no-trunc --filter label=org.overnet.systemd-unit=overnet-irc.service --format {{.ID}}') printf '%s\n' "$IRC_CID";;
  "healthcheck run $RELAY_CID"|"healthcheck run $IRC_CID") exit 0;;
  "port $IRC_CID") echo '6667/tcp -> 127.0.0.1:6667';;
  *) exit 1;;
esac
SH
cat >"$fixture/bin/timeout" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
# Use the real timeout on a genuinely stalled restart, with a shortened
# timeout for speed. Validate the budget the installer actually requested.
if [[ "${TEST_RELAY_RESTART:-ok}" == stalled && "${*:3}" == 'systemctl --user restart overnet-authority-relay.service' ]]; then
  [[ "$1" == --kill-after=1s && "$2" =~ ^([1-9]|[1-5][0-9]|60)s$ ]]
  shift 2
  exec /usr/bin/timeout --kill-after=1s 0.1s "$@"
fi
exec /usr/bin/timeout "$@"
SH
cat >"$fixture/fixture/quadlet-check.sh" <<'SH'
#!/usr/bin/env bash
echo 'quadlet-check' >>"$TRACE"
[[ "${TEST_QUADLET:-ok}" == ok ]]
SH
chmod +x "$fixture/bin/"* "$fixture/fixture/quadlet-check.sh"
installer="$fixture/fixture/install.sh"

fail_install() {
  if "$@" >"$fixture/output" 2>&1; then
    echo 'install-test: unexpectedly succeeded' >&2
    exit 1
  fi
}
no_mutations() {
  if [[ -e "$unit_dir" ]] || grep -Eq 'daemon-reload|restart' "$TRACE"; then
    echo 'install-test: preflight changed the installation' >&2
    exit 1
  fi
}

: >"$TRACE"
fail_install env TEST_BUS=bad "$installer"
grep -Fq 'Cannot reach the systemd user manager' "$fixture/output"
if grep -Fq podman "$TRACE"; then exit 1; fi
no_mutations

: >"$TRACE"
fail_install env TEST_RELAY_IMAGE=1 TEST_IRC_IMAGE=1 "$installer"
grep -Fq 'podman pull quay.io/overnet/relay:main' "$fixture/output"
grep -Fq 'podman build -f irc-server/deploy/podman/Containerfile' "$fixture/output"
no_mutations

: >"$TRACE"
fail_install env TEST_RELAY_IMAGE=125 "$installer"
grep -Fq 'Could not check the local Podman store' "$fixture/output"
no_mutations

: >"$TRACE"
fail_install env TEST_QUADLET=bad "$installer"
grep -Fq 'No units were installed.' "$fixture/output"
no_mutations

: >"$TRACE"
fail_install env TEST_RELAY_STATE=failed "$installer"
grep -Fq 'journalctl --user -u overnet-authority-relay.service' "$fixture/output"
if grep -Fq 'restart overnet-irc.service' "$TRACE"; then exit 1; fi

: >"$TRACE"
fail_install env TEST_RELAY_RESTART=bad "$installer"
grep -Fq 'overnet-authority-relay.service did not start' "$fixture/output"
if grep -Fq 'restart overnet-irc.service' "$TRACE"; then exit 1; fi

: >"$TRACE"
fail_install env TEST_RELAY_RESTART=stalled "$installer"
grep -Fq 'overnet-authority-relay.service restart did not finish within 60 seconds' "$fixture/output"
if grep -Eq 'restart overnet-irc.service|healthcheck run' "$TRACE"; then exit 1; fi

mkdir -p "$unit_dir/overnet-irc.container.d"
echo 'keep this override' >"$unit_dir/overnet-irc.container.d/90-test.conf"
: >"$TRACE"
"$installer" >"$fixture/output"
grep -Fq '127.0.0.1:6667' "$fixture/output"
grep -Fxq 'keep this override' "$unit_dir/overnet-irc.container.d/90-test.conf"
cat >"$fixture/expected" <<TRACE
systemctl --user show-environment
podman image exists quay.io/overnet/relay:main
podman image exists localhost/overnet-irc:latest
quadlet-check
systemctl --user daemon-reload
systemctl --user restart overnet-authority-relay.service
systemctl --user show -p ActiveState --value overnet-authority-relay.service
podman ps --no-trunc --filter label=org.overnet.systemd-unit=overnet-authority-relay.service --format {{.ID}}
podman healthcheck run $RELAY_CID
systemctl --user is-active --quiet overnet-authority-relay.service
podman ps --no-trunc --filter label=org.overnet.systemd-unit=overnet-authority-relay.service --format {{.ID}}
systemctl --user restart overnet-irc.service
systemctl --user show -p ActiveState --value overnet-irc.service
podman ps --no-trunc --filter label=org.overnet.systemd-unit=overnet-irc.service --format {{.ID}}
podman healthcheck run $IRC_CID
systemctl --user is-active --quiet overnet-irc.service
podman ps --no-trunc --filter label=org.overnet.systemd-unit=overnet-irc.service --format {{.ID}}
podman port $IRC_CID
TRACE
diff -u "$fixture/expected" "$TRACE"
for file in "$here"/stack/*; do cmp "$file" "$unit_dir/${file##*/}"; done
: >"$TRACE"
TEST_EXTRA_CONTAINER=1 "$installer" >"$fixture/output"
[[ $(grep -c 'ps --no-trunc --filter label=org.overnet.systemd-unit=overnet-authority-relay.service' "$TRACE") -eq 3 ]]
[[ $(grep -c "podman healthcheck run $RELAY_CID" "$TRACE") -eq 1 ]]
grep -Fxq 'keep this override' "$unit_dir/overnet-irc.container.d/90-test.conf"
echo 'install-test: PASS'
