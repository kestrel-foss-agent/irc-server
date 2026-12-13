#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
tag=v0.0.1-test
irc_sha="$(printf '%040d' 1)"
relay_sha="$(printf '%040d' 2)"
irc_digest="sha256:$(printf '%064d' 3)"
relay_digest="sha256:$(printf '%064d' 4)"
asset="overnet-irc-$tag-linux-amd64.tar.gz"
build() {
  bash "$1/package-release.sh" "$tag" "$irc_sha" "$relay_sha" "$irc_digest" "$relay_digest" "$2"
}
build "$here" "$work/genuine"
build "$here" "$work/repeat"
cmp "$work/genuine/$asset" "$work/repeat/$asset"
mkdir "$work/unpacked"
tar -C "$work/unpacked" -xzf "$work/genuine/$asset"
grep -Fxq "Image=quay.io/overnet/irc@$irc_digest" "$work/unpacked/stack/overnet-irc.container"
grep -Fxq "Image=quay.io/overnet/relay@$relay_digest" "$work/unpacked/stack/overnet-authority-relay.container"
grep -Fxq 'PublishPort=127.0.0.1:6667:6667' "$work/unpacked/stack/overnet-irc.container"
if grep -q '^PublishPort=' "$work/unpacked/stack/overnet-authority-relay.container"; then
  echo 'release unexpectedly publishes the relay port' >&2
  exit 1
fi
if bash "$here/package-release.sh" "$tag" "$irc_sha" "$relay_sha" latest "$relay_digest" "$work/bad"; then
  echo 'package accepted a mutable tag' >&2
  exit 1
fi
[[ ! -e "$work/bad" ]]

# Observe the verified command's handoff without starting services.
cp -r "$here" "$work/fixture"
cat > "$work/fixture/install.sh" <<'SH'
#!/usr/bin/env bash
printf 'installer\n' >> "$OPERATIONS"
SH
build "$work/fixture" "$work/bundle"
mkdir "$work/bin"
cat > "$work/bin/systemctl" <<'SH'
#!/usr/bin/env bash
[[ "$*" == '--user show-environment' ]]
SH
cat > "$work/bin/podman" <<'SH'
#!/usr/bin/env bash
case "$1" in
  info) echo 'true v2';;
  pull)
    printf '%s\n' "$*" >> "$OPERATIONS"
    [[ "$2" != "${FAIL_IMAGE:-}" ]]
    ;;
  *) exit 9;;
esac
SH
cat > "$work/bin/curl" <<'SH'
#!/usr/bin/env bash
while (($#)); do
  case "$1" in
    --output) cp "$DOWNLOAD" "$2"; exit;;
    *) shift;;
  esac
done
exit 9
SH
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH" OPERATIONS="$work/operations"
export DOWNLOAD="$work/bundle/$asset"
run_command() { bash "$work/bundle/install-command.txt"; }
if [[ $EUID -ne 0 && "$(uname -s):$(uname -m)" == Linux:x86_64 ]]; then
  run_command
  printf '%s\n' "pull quay.io/overnet/relay@$relay_digest" "pull quay.io/overnet/irc@$irc_digest" installer > "$work/expected"
  cmp "$work/expected" "$OPERATIONS"

  : > "$OPERATIONS"
  export FAIL_IMAGE="quay.io/overnet/irc@$irc_digest"
  if run_command > "$work/failure" 2>&1; then exit 1; fi
  grep -Fq 'No service files changed.' "$work/failure"
  if grep -Fxq installer "$OPERATIONS"; then
    echo 'installer ran despite a failed image pull' >&2
    exit 1
  fi
  unset FAIL_IMAGE

  : > "$OPERATIONS"
  # Change the release bytes without changing the trusted expected checksum.
  printf '\n' >> "$DOWNLOAD"
  if run_command > "$work/failure" 2>&1; then exit 1; fi
  grep -Fq 'Bundle checksum mismatch' "$work/failure"
  [[ ! -s "$OPERATIONS" ]]
else
  echo 'release-test: skipping operator command (requires non-root Linux x86-64)'
fi
echo 'release-test: PASS'
