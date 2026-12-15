# Operations

## Install

Arch Linux, from a package checkout:

```sh
makepkg -si
```

The PKGBUILD builds from the repository's `main` branch with
`cargo build --release --locked` and installs `/usr/bin/luwe-services`, the user
unit, both session-bus activation files and the `consumer-probe` diagnostic
binary. Without a package, `make install` builds with Cargo and installs the
same files below `PREFIX` (default `/usr`); `cargo build --release` produces
`target/release/luwe-services` on its own. There is no Python runtime.

## Start, stop, inspect

```sh
systemctl --user daemon-reload
systemctl --user start luwe-services.service     # usually started by the bus
systemctl --user status luwe-services.service
journalctl --user -u luwe-services.service -b
luwe-services --version                          # protocol and package version
consumer-probe snapshot network                  # one snapshot, same as a consumer
```

The service owns `org.luwe.Services` and `org.luwe.Services1` on the session
bus. A missing name means the service is not ready; that is different from a
backend being `offline`. `systemctl --user stop` sends SIGTERM; the service then
cancels undispatched actions, marks dispatched ones `unknown/source_changed`,
and closes subscriptions before exiting.

## Upgrade

1. Install the new package version.
2. `systemctl --user daemon-reload && systemctl --user restart luwe-services.service`.
3. Restarting invalidates every cursor and action ticket: the Shell and Settings
   re-read snapshots. A pending action becomes `unknown`; it is never replayed.
4. Check `GetDiagnostics` for per-backend health, missing interfaces, version
   probe, last snapshot time, capability-off reason and metrics
   (`backend_state`, `snapshot_latency_ms`, `action_total`, `resync_total`,
   `active_subscriptions`).

ADR-005's version lock (ALA snapshot date plus exact `pkgver-pkgrel`) applies to
the distribution baseline core system dependencies. LUWE's own packages are
testing-AUR style VCS packages built from the latest `main` commit without a
hash pin; record the installed `main` commit as release evidence. Until the
release manifest provides the baseline locks, do not claim formal distribution
support.

## Backend failure

Each domain has its own health. `stale` means this generation had a snapshot and
the backend is currently unreachable; `offline` means it never got one;
`incompatible` means a required interface is missing. On failure every write
capability of that domain is set to `false` and its reason is recorded in
diagnostics; the last observed resources stay with `health=stale`. Reconnect
starts a new source generation, removes vanished resources and requires both
consumers to re-read. Actions for a failed backend are refused with
`backend_unavailable` or `backend_incompatible` and never call the adapter;
unrelated domains keep working.

## Write authorization

ADR-004 option A requires a formal, caller-bound authorization artifact per
backend. The default gate (`DenyAll`) issues no permit, so shared/system writes
are refused with `authorization_unavailable` and no backend call is made. The
only executed write path is login-owned audio stream volume/mute, where the
service itself proves stream ownership through logind and the caller's session.
Do not "fix" this by running the service as root or by passing a UID to the
backend.

## Rollback

Stop the service, reinstall the previous package version, and restart. There is
no on-disk state to migrate: projections are rebuilt from the backends and the
action ledger is in memory.
