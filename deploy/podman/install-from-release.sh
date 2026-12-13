# This body is embedded in the release notes' install command. The command
# supplies the release URL and expected checksum before this code runs.
set -euo pipefail
fail() { printf 'install-release: %s\n' "$*" >&2; exit 1; }
[[ $EUID -ne 0 ]] || fail 'Run as your deployment user without sudo.'
[[ "$(uname -s):$(uname -m)" == Linux:x86_64 ]] || fail 'This release is for Linux x86-64.'
for command in curl tar gzip sha256sum podman systemctl timeout; do
  command -v "$command" >/dev/null || fail "Required command not found: $command"
done
systemctl --user show-environment >/dev/null \
  || fail 'Cannot reach the systemd user manager. Log in as the deployment user.'
[[ "$(podman info --format '{{.Host.Security.Rootless}} {{.Host.CgroupsVersion}}')" == 'true v2' ]] \
  || fail 'Rootless Podman with cgroups v2 is required.'

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
curl --proto '=https' --proto-redir '=https' --location --fail --silent --show-error \
  --connect-timeout 15 --max-time 180 --output "$work/release.tar.gz" "$url"
printf '%s  %s\n' "$expected" "$work/release.tar.gz" | sha256sum --check --status \
  || fail 'Bundle checksum mismatch. Nothing was installed.'
tar --extract --gzip --file "$work/release.tar.gz" --directory "$work" --no-same-owner
for unit in overnet-authority-relay overnet-irc; do
  image="$(sed -n 's/^Image=//p' "$work/stack/$unit.container")"
  case "$unit" in
    overnet-authority-relay) repo=relay ;;
    overnet-irc) repo=irc ;;
  esac
  digest="${image#quay.io/overnet/$repo@}"
  [[ "$image" == "quay.io/overnet/$repo@$digest" && "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] \
    || fail "Invalid image reference for $unit."
  timeout --kill-after=5s 300s podman pull "$image" \
    || fail "Could not pull $image. No service files changed."
done
bash "$work/install.sh"
