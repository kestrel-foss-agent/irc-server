# Private rootless Quadlet worker update proof (not run)

The adjacent workflow is a review template outside `.github/workflows`. Do not
enable it or publish source without separate approval. Before enabling a
disposable manual run, make exact Core commit
`711a571c1e2d66f21c77153d13c23137652adb9f` reachable in the approved fork and
verify the reviewed harness commit descends from IRC
`90417161e63e6dcb51dccfe27106bec84c031901`. The template archives those two
product commits and builds both existing production Containerfiles from them.
The helper units pin the locally built image IDs; no registry push, credential
secrets, or automatic update/restart is part of this proof.

Podman 4.9 or newer is a lower bound, not an equality test or a claim of tested
compatibility. The
[4.9.3 Quadlet manual](https://docs.podman.io/en/v4.9.3/markdown/podman-systemd.unit.5.html)
includes the relevant user namespace, volume, published port, and pull policy
keys. The runner must still prove a real cgroups-v2 rootless Podman backend and
working systemd user manager, render the actual units with the installed
generator, and start the units. If a hosted VM lacks these, use another approved
disposable systemd VM and record its exact OS, Podman/network backend, and
version; do not replace either service with a host process, Docker, or a
fabricated unit result.

Acceptance is one opt-in test with one pair of actual temporary container IDs
and host PIDs. The helper verifies each TCP publication is only 127.0.0.1.
Synthetic snapshot enrollment, SASL grants, and verified TLS remain local.
The existing installed-service test exercises damaged artifact, matched
restore rejection, matched commit, same-digest request freshness, changed
worker-owned NAMES behavior, and once-only chat and delegated TOPIC. To prove
an actual no-receipt timeout, it pauses the existing IRC container after a
healthy commit, stages another operator request, requires exit 75 and the
matching unknown receipt text, leaves the selector untouched, then unpauses.
It requires a rejection for that exact request and checks that the TLS endpoints,
container IDs, and member order stay the same. This pause is a test fixture,
not an upgrade procedure. If rootless cgroup freezing is missing,
the required timeout case fails rather than being skipped or mocked.

Rescue artifacts contain bounded TAP, source refs, Podman diagnostics,
transient unit rendering, short service/relay logs, container identity
summaries and final receipt. Never upload the fixture directory, TLS keys, or
raw relay store. No check of the real rootless container path has run yet.
