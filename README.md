# luwe-services

`luwe-services` gives the LUWE shell and Settings one consistent view of Linux
network, audio, power, Bluetooth, and storage services. It adapts each backend;
it does not own the hardware facts or replace the system service.

## Where it sits

- Consumed by `luwe-shell` (status area and quick settings) and
  `luwe-settings` (sound, network, Bluetooth and devices, power and storage
  pages). Both consumers read the same backend facts.
- Talks to the Linux backends for networking, audio, power, Bluetooth, and
  volumes, and reports what those backends actually did.
- Has no standalone window: users meet it through the shell and Settings, and
  there is no separate services application to open.

## Design intent

- Help both consumers tell the difference between this login's audio streams
  and a shared physical network interface, and show the scope of what a change
  affects.
- Distinguish "refused" from "result unknown" when a backend is interrupted,
  and recover from a fresh snapshot instead of replaying old requests.
- Show power, Bluetooth, and storage summaries without granting extra actions:
  a summary must not become a write permission or a volume access permission.

## What it will not do

- Store personal preferences; that belongs to Settings.
- Replace NetworkManager or PipeWire, or program display and input hardware.
- Expose unverified system actions for writing, or widen a data projection
  because the caller looks like an adapter.

## Status

**Design only.** This repository contains no code, no build, no package, and no
release, so there is nothing to install or run yet. The authoritative behavior
is the design in the project design repository (`tsic/lume-design`, private;
ask a maintainer for access), under `luwe-services/`:

- `01-scope.md` — position, goals, scope, and forbidden behavior.
- `design/contracts.md` and `design/modules.md` — external contracts and module
  responsibilities.
- `usage/scenarios.md` and `usage/prototype.md` — how the same facts appear in
  the shell and Settings, including offline and recovery states.
- `verification/criteria.md` and `verification/uat.md` — acceptance criteria and
  user acceptance steps.

## Contributing

There is no contribution guide, test suite, release process, or security
policy published yet; open an issue here for now. No license has been declared.
