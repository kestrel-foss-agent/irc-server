# Overnet IRC server — podman deployment

This directory packages a private IRC deployment: the IRC frontend, its
authority relay, a shared network, and persistent state. After preparing the
images, install and start the deployment with one command:

```bash
./irc-server/deploy/podman/install.sh
```

The installer uses the complete, checked-in [Quadlet](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
configuration in `stack/`. The services already agree on their network, relay
URL, and startup order. IRC is published on the server's loopback interface;
the relay is accessible only inside the container network.

It deploys the `overnet-irc-server service` command — the same entrypoint
`deploy/systemd/overnet-irc.service` drives. The service is a supervisor: it
generates a signing key if one is not present, then runs the IRC listener as a
child process and reports readiness through a health file.

## Contents

| File | Purpose |
| --- | --- |
| `Containerfile` | Builds the image from sibling core-perl / relay-perl / adapter-irc-perl / irc-server checkouts. |
| `install.sh` | Installs the deployment and starts both services. |
| `stack/` | Complete private deployment: two containers, two state volumes, and their shared network. |
| `overnet-irc.container` / `overnet-irc.volume` | Optional standalone frontend configuration, also used by the image smoke test. |

## Prerequisites

- `podman` 4.9+ (Quadlet support) with a usable `systemd --user` session. For a
  login-independent service, enable lingering: `loginctl enable-linger`.
- A workspace containing sibling `core-perl/`, `relay-perl/`,
  `adapter-irc-perl/`, and `irc-server/` checkouts. Overnet core, the relay
  library, and the IRC adapter are used from their source trees (they are not on
  CPAN under the names the programs require), so all four must be present in the
  build context.

For example, as your deployment user:

```bash
git clone https://github.com/overnet-project/overnet-perl.git
git clone https://github.com/overnet-project/irc-server.git overnet-perl/irc-server
cd overnet-perl
```

## Prepare the images

Run from the workspace directory that holds all four checkouts:

```bash
podman build \
  --file irc-server/deploy/podman/Containerfile \
  --tag localhost/overnet-irc:latest \
  .

podman pull quay.io/overnet/relay:main
```

## Install and start (rootless)

Run as the same unprivileged user that prepared the images:

```bash
./irc-server/deploy/podman/install.sh
```

The installer copies the packaged configuration to
`~/.config/containers/systemd/` (or `$XDG_CONFIG_HOME/containers/systemd/`),
reloads systemd, then restarts the authority relay followed by IRC. It uses the
images already present on the server. Startup errors are reported by systemd
and Podman. The installer does not wait for application readiness; the
configured container health checks monitor the listeners after startup.
The packaged units start with the user manager; enable lingering if they must
start at boot and survive logout. Re-running the installer refreshes these unit
files and restarts both services while retaining the existing state volumes.

Manage them like any user service:

```bash
systemctl --user status overnet-authority-relay overnet-irc
journalctl --user -u overnet-irc -f
```

## Verify

The service records readiness in a health file inside the state volume:

```bash
podman exec overnet-irc cat /var/lib/overnet/irc/health.json   # "status":"ready"
```

The Quadlet unit also defines a podman health check that opens a TCP connection
to the listener; `podman healthcheck run overnet-irc` runs it on demand. To
connect with an IRC client (loopback by default):

```bash
# e.g. irssi -c 127.0.0.1 -p 6667
```

## Hosted channels

The packaged deployment runs the relay image's `authority` role. Both services
use `ws://overnet-authority-relay:7448`, and IRC sets the group host to
`groups.overnet.local`. These settings are already present in `stack/`; they
require no operator edits. The server announces `irc.overnet.local` on network
`overnet`; use those values when configuring your client's auth agent.

The installer establishes the services, not group membership. Admit test
identities to the hosted channels before testing channel access. If importing
group-metadata snapshots, configure the authority relay's trusted signers with
`--snapshot-pubkey`; it trusts none by default. See the authority-relay section
of `relay-perl/deploy/podman/README.md`.

For access from your workstation, keep the loopback binding and open an SSH
tunnel:

```bash
ssh -N -L 16667:127.0.0.1:6667 USER@HOME_SERVER
```

Point your local Overnet auth proxy at `127.0.0.1:16667`, then connect your IRC
client to that proxy. The main IRC README documents identity and proxy setup.

## Configuration

The installer owns the packaged unit files. Put local changes in Quadlet
drop-ins, such as `~/.config/containers/systemd/overnet-irc.container.d/`, so
re-running it preserves your overrides. When replacing `Exec=`, include the
complete argument list from the packaged unit. Then reload and restart:

```bash
systemctl --user daemon-reload
systemctl --user restart overnet-irc
```

Commonly adjusted arguments:

| Argument | Meaning |
| --- | --- |
| `--server-name` | Server name announced to IRC clients. |
| `--network` | Overnet network name. |
| `--group-host` | Host suffix used when mapping channels to groups. |
| `--authority-relay-url` | Relay that backs hosted channels (see above). |
| `--signing-key-file` | Signing key path; must stay inside the mounted volume. |

Run `podman run --rm overnet-irc:latest --help` for the full argument list.

## State and identity

The `overnet-irc-state` named volume, mounted at `/var/lib/overnet/irc`, holds
the auto-generated signing key. **It must persist** — losing it changes the
server's Nostr identity. Inspect or back it up:

```bash
podman volume inspect overnet-irc-state
```

## TLS and public exposure

`PublishPort` defaults to `127.0.0.1:6667:6667`, so the server is reachable
only from the host. For public exposure, terminate TLS in a reverse proxy in
front of the loopback listener (recommended), or enable the service's built-in
TLS by adding `--tls` (with `--tls-cert-chain-file` / `--tls-private-key-file`,
or letting it self-sign) and publishing the TLS port.

## Updating

Rebuild the IRC image, explicitly pull any desired relay update, and rerun the
installer. The state volumes are independent of the images, so the signing key
and event store are retained:

```bash
podman build --file irc-server/deploy/podman/Containerfile --tag localhost/overnet-irc:latest .
podman pull quay.io/overnet/relay:main
./irc-server/deploy/podman/install.sh
```

## Standalone frontend

For an IRC frontend without a hosted-channel relay, install only the original
`overnet-irc.container` and `overnet-irc.volume` files beside this README. The
default `install.sh` installs the complete hosted deployment instead.

### Experimental local NAMES worker (optional)

The checked-in Quadlets do **not** enable this experiment. The IRC service
already decides which names a client may see and in what order. The optional
worker receives only those already visible entries, including any role
prefixes. It can return a permutation of that list, not add names or change
access. The supplied [reference worker](names-worker.pl) returns the list as-is,
so it does not change the default NAMES reply.

Use the reference artifact from the same reviewed IRC source checkout or source
distribution as the running image. It uses the matching Core worker protocol,
not a supported external plugin interface. Worker code runs with the IRC
service UID and its permissions. **This is not a sandbox.** Treat the artifact
and its Perl dependencies like server code; do not load unreviewed scripts,
download a worker automatically, or put credentials in the artifact.

#### Opt in on a private rootless instance

Use two operator-owned directories. The worker/selector directory is
read-only **inside** the container; the operator's installer writes to it from
the host. The separate receipt directory is writable by the running IRC service
and readable by the operator. Mount the directories, not the individual
selector or receipt files, because updates replace those files atomically.

For example, create these directories as your deployment user, then add the
following to the `[Container]` section of your **private copy** of the IRC
Quadlet. Replace `/home/operator` with the actual deployment user's home.
Keep the relay, bind addresses, and existing IRC options unchanged.

```sh
worker_dir="$HOME/.local/state/overnet-irc-worker"
install -d -m 0700 "$worker_dir" "$worker_dir/releases" "$worker_dir/receipts"
```

```ini
[Container]
Volume=/home/operator/.local/state/overnet-irc-worker/releases:/worker-releases:ro,Z
Volume=/home/operator/.local/state/overnet-irc-worker/receipts:/worker-receipts:rw,Z
Environment=OVERNET_EXPERIMENT_IRC_WORKER_SELECTOR=/worker-releases/desired
Environment=OVERNET_EXPERIMENT_IRC_WORKER_RELEASES=/worker-releases
Environment=OVERNET_EXPERIMENT_IRC_WORKER_STATUS=/worker-receipts/status
```

Set permissions and user namespace mapping so the container's service UID can
read the first directory and write the second. For a fresh private instance
using the image's service account, an option is Podman's
[`keep-id:uid=...,gid=...` mapping][podman-userns], using the image service
account's actual UID and GID. Do not change a populated instance's mapping
without checking its existing state volume ownership. Do not make either
directory world-writable to fix a mapping problem. The normal installer
rewrites the checked-in unit files; keep the optional changes in your own
configuration, and reapply them if you use the full installer again.

Installing these mounts and environment settings requires a planned IRC
service restart once. With an already installed private unit, reload the user
manager and restart `overnet-irc.service` at a suitable time. Wait for its
normal readiness before staging. No worker starts automatically on a cold
start, even if the selector and a prior commit receipt still exist. Clients use
built-in NAMES while you decide whether to stage a fresh request.

#### Stage an explicitly trusted local artifact

Use the host paths corresponding to the mounts above. Supply the independently
verified SHA-256 for the exact reviewed file (maximum 32 KiB). A digest checks
byte identity, not who authorized or published the code.

```sh
export OVERNET_EXPERIMENT_IRC_WORKER_SELECTOR="$worker_dir/releases/desired"
export OVERNET_EXPERIMENT_IRC_WORKER_RELEASES="$worker_dir/releases"
export OVERNET_EXPERIMENT_IRC_WORKER_STATUS="$worker_dir/receipts/status"
./deploy/podman/install.sh --stage-worker /absolute/path/to/names-worker.pl EXPECTED_SHA256
```

The existing installer stages the file and waits for the **matching** digest
and request receipt. It never pulls images, calls systemd, or restarts either
service in this mode. Exit 0 confirms that request committed; exit 65 means
rejected. Exit 75 without a matching receipt means the result is unknown;
use `./deploy/podman/install.sh --worker-status EXPECTED_SHA256 REQUEST_ID` to
check the same request without staging another update. If receipt publication
was temporarily blocked, the same running host retries it. The status file
holds the latest decision, not a history or a guarantee that the worker is
still alive.

A staged request expires after 15 seconds on the shared Linux monotonic
clock. The operator's Perl and the IRC service must share a Linux time
namespace; the service rejects requests from a different one. A request
that missed its deadline cannot switch workers, but neither a missing
receipt nor exit 75 undoes a switch that already happened.
A rejected candidate leaves a healthy active worker in place. If the active
worker exits or cannot settle a call, IRC falls back to built-in ordering
without replay or automatic restart. Stage the trusted reference artifact
again with a fresh request to recover optional worker operation.

This is a worker-only replacement. Running the installer with **no arguments**
still replaces the installed unit files and restarts both services. Replacing
the IRC OCI image or restarting the stable service **disconnects clients**.
Neither is covered by this experiment. The
[disposable Quadlet verification plan](worker-quadlet-hosted.md) is separate
from the production configuration.

[podman-userns]: https://docs.podman.io/en/v4.9.3/markdown/podman-run.1.html#userns-mode
