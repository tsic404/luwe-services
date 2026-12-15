# luwe-services

`luwe-services` gives the LUWE shell and Settings one consistent, per-login view
of Linux network, audio, power, Bluetooth and storage services, and reports what
the backend actually did. It adapts each backend; it does not own hardware facts
or replace the system service.

## Status

Rust implementation of the frozen design at
`tsic/lume-design@ac8715bf379983d5022943c04a3f70074f78de2c`
(`luwe-services/`, ADR-005 accepted). Read, subscription and action paths are
implemented against the real system backends. Shared writes stay closed because
ADR-004 option A requires a permit the backend can consume; the default gate
issues none. Login-owned audio stream writes are the only executed write path.
See [Unverified scope](#unverified-scope).

## Build and test

Requires a Rust toolchain (1.80 or newer). The session bus is the only runtime
dependency; there is no Python runtime.

```sh
cargo build --release          # target/release/luwe-services
cargo test --locked            # unit + private-bus integration tests
cargo fmt --check && cargo clippy --all-targets -- -D warnings
```

`cargo test` includes a real `dbus-daemon` integration test that starts two
consumer processes, checks both see the same revision, that a Delta reaches a
subscriber, that the third consumer is refused with `consumer_limit`, and that
the daemon exits cleanly on SIGTERM. `dbus-daemon` must be installed.

`.github/workflows/ci.yml` runs the same commands on pull requests. (A token
without the GitHub `workflows` scope cannot push that file; the repository owner
must wire the workflow from an account that can.)

`make` wraps the same commands; `make install` installs the binary, the user
unit and both session-bus activation files below `PREFIX` (default `/usr`).

## Install (Arch Linux)

The selected first release combination is Arch Linux with an Arch Linux Archive
snapshot lock for the distribution baseline (ADR-005 option D). `luwe-services`
itself is a testing-AUR style VCS package: it builds the latest `main` commit
without a hash pin, and the installed `main` commit is recorded as evidence:

```sh
makepkg -si
```

This installs `/usr/bin/luwe-services`, the user unit
`/usr/lib/systemd/user/luwe-services.service`, both session-bus activation files
and the `consumer-probe` diagnostic binary. ADR-005 version locks (ALA snapshot
date plus exact `pkgver-pkgrel`) apply only to the release-baseline core system
dependencies, not to LUWE's own packages. No licence has been declared yet, so
distribution is not authorized.

## Run and verify

The service is started on demand by the session bus, or explicitly:

```sh
systemctl --user daemon-reload
systemctl --user start luwe-services.service
systemctl --user status luwe-services.service
```

A healthy instance owns both `org.luwe.Services` (bootstrap) and
`org.luwe.Services1` (version 1). `luwe-services --version` prints the protocol
version. `consumer-probe snapshot <domain>` reads one snapshot; `watch` follows
deltas and heartbeat. Diagnostics are available per caller through
`GetDiagnostics` and never contain account names, SSIDs, stream names, volume
labels or credentials.

## What it provides

- One projection per login and domain: `network`, `audio`, `upower`,
  `power_profile`, `power_action`, `bluetooth`, `volume`, `display_brightness`,
  `keyboard_backlight`, `account_profile`, `time_zone`, `keyboard_layout`.
- Versioned bootstrap negotiation, snapshot/subscribe with cursors and
  generations, strictly increasing revisions, gap/stale-cursor/overflow resync,
  heartbeat, and periodic backend refresh so both consumers see changes.
- Action requests with typed targets, expected revisions, idempotent request ids,
  the C-96 state machine, 5 s/30 s timeouts and a 10-minute query window.
- Per-backend health (`connecting`, `online`, `stale`, `offline`,
  `incompatible`), independent failure, source-generation renewal on reconnect,
  removed-resource deltas and capability closure when a backend is not online.
- A consumer client state machine that applies only consecutive revisions and
  reloads on gaps, foreign generations and 30 s without a heartbeat.

## Layout

```text
src/protocol.rs        wire vocabulary, domain/backend table, error names
src/model.rs           resource, cursor, snapshot and delta encoding
src/projection.rs      one projection per login and domain (revisions, health)
src/subscriptions.rs   delta fan-out, gap and overflow handling
src/actions.rs         action ledger and state machine
src/actions_service.rs validation order and the ADR-004 permit boundary
src/service.rs         per-login contexts, quotas, refresh, capabilities, metrics
src/adapters/          one adapter per backend, real D-Bus/CLI calls
src/daemon.rs          zbus endpoint, caller resolution, refresh/heartbeat loops
src/client.rs          consumer client and subscription state machine
src/bin/consumer_probe.rs  diagnostic probe used by the integration test
```

## Unverified scope

This checkout was developed on a workstation with NetworkManager, UPower,
logind and PipeWire/WirePlumber. The following could not be verified against
real hardware here and must be exercised on the isolated test environment
before any release claim:

- Bluetooth (BlueZ), UDisks2, AccountsService, timedated, localed and
  power-profiles-daemon are not installed on the development host; their
  adapters report `offline` here. Their parsing and capability rules are covered
  by fixtures shaped like the real D-Bus properties.
- No audio sink/source was present, so audio volume/mute/route round-trips were
  only exercised through fixtures; stream ownership is resolved through logind,
  which has no graphical session on this host.
- No external display delegation (Seatloom) and no approved keyboard-backlight
  device backend exist, so those writes are closed by design, not by a bug.
- All shared/system writes are closed because no backend has a proven,
  caller-bound authorization artifact yet (ADR-004 option A). Login-scoped audio
  writes on the caller's own streams are the only executed write path.
- There is no graphical logind session on the development host; the production
  `caller_from_session` acceptance and rejection branches are covered by
  `tests/resolver.rs`, and the bus integration test still uses a credential
  resolver, not a real login.

System actions were never executed against the user's real accounts, network,
power, storage or devices. Recovery condition: an isolated, authorized test host
with the backends above, a graphical logind session, and a signed
per-backend subject-binding mechanism.

## Documentation

- [Protocol reference](docs/ref/protocol.md): methods, fields, errors, limits.
- [Module map](docs/dev/map.md): design clause → symbol → named test → entry.
- [Operations](docs/ops/runbook.md): install, upgrade, diagnostics, rollback.

## Contributing

Tests are required for behaviour changes; `cargo test --locked` must pass.
Commit messages follow the project's development rules. No security policy or
licence is published yet; open an issue in this repository.
