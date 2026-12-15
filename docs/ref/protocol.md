# Protocol reference (version 1)

The wire encoding is this implementation's choice; the design fixes field
*semantics* (C-94/C-96), not a byte layout. Every method takes and returns
`a{sv}` variant dictionaries, so a consumer can ignore fields it does not know —
which is what "optional fields only grow within a major version" requires.

## Bootstrap

Name `org.luwe.Services`, object `/org/luwe/Services`, interface
`org.luwe.Services.Bootstrap1`.

`Negotiate(requested_major: u16) -> a{sv}`

| field | type | meaning |
| --- | --- | --- |
| `outcome` | `s` | `supported` |
| `endpoint_name` | `s` | `org.luwe.Services1` |
| `interface_name` | `s` | `org.luwe.Services1` |
| `protocol_major` | `u` | 1 |
| `protocol_minor` | `u` | 0 |
| `supported_majors` | `au` | `[1]` |

An unsupported major is refused with D-Bus error
`org.luwe.Services.Error.protocol_mismatch`; its body is JSON with
`reason_code`, `message_key` and `supported_majors`. No version endpoint is used
in that case.

## Version 1 endpoint

Name `org.luwe.Services1`, object `/org/luwe/Services1`, interface
`org.luwe.Services1`. The caller must be a process in exactly one *active,
graphical* logind session whose UID matches the D-Bus credential UID; otherwise
every method is refused with `unauthenticated`.

### GetSnapshot(domain: s) -> a{sv}

Fields: `protocol_major`, `protocol_minor`, `login_id`, `login_generation`,
`domain`, `backend_id`, `source_generation`, `revision` (`t`), `observed_at`
(`t`, monotonic ns), `health`, `capabilities` (`a{sv}`), `resources`
(`aa{sv}`: `id`, `generation`, `kind`, `scope`, `fields`, `missing_fields`),
`cursor` (`s`, opaque).

`health` is one of `connecting`, `online`, `stale`, `offline`, `incompatible`.
D-Bus variants cannot carry null, so a field with no observation is omitted from
`fields` and named in `missing_fields`; that pair is the documented explicit
representation. It is never an empty string or a zero standing in for a value.

Write capabilities are `false` unless the backend is `online` **and** either the
action is a login-owned audio stream write this service enforces itself, or the
ADR-004 permit route is proven for that backend. The reason for a closed
capability is reported by `GetDiagnostics`, not as a separate wire field.

A response whose actual D-Bus encoding exceeds 4 MiB is refused with
`resource_limit/snapshot_too_large`; there is no partial snapshot.

### Subscribe(domain: s, cursor: s) -> a{sv}

Returns `subscription_id`, `domain`, `backend_id`, `login_generation`,
`source_generation`, `revision`, `cursor`. The service keeps no replay buffer,
so any cursor that does not match the current generation and revision is refused
immediately with `resync_required`:

| situation | `reason_detail` |
| --- | --- |
| login/backend/source generation mismatch | `source_changed` |
| same generation, older or newer revision | `cursor_expired` |

Deltas are `Delta(a{sv})` signals sent **only to the subscribing connection**.

### Unsubscribe(subscription_id: s)

Frees the subscription slot and stops deltas. The service sends a private
`Unsubscribed(a{sv})` signal (`subscription_id`) to that connection only.

### SubmitAction(a{sv}) -> a{sv}

| field | type | required |
| --- | --- | --- |
| `request_id` | `s` | 32 hex digits (128-bit) |
| `action` | `s` | one of the C-96 action kinds |
| `purpose` | `s` | `shell_control`, `settings_change`, `system_action` |
| `scope` | `s` | `login`, `seat`, `system`; must equal the scope derived from the action and target resource |
| `login_id`, `login_generation`, `source_generation` | `s` | yes |
| `expected_revision` | `t` | yes |
| `targets` | `a(sss)` | kind, opaque id, generation |
| `values` | `a{sv}` | action-specific |

Result fields: `protocol_major`, `protocol_minor`, `request_id`, `action`,
`state`, `domain`, `backend_id`, `login_id`, `login_generation`,
`source_generation`, `revision`, `observed_at`, `health`, and when not `applied`,
`reason_code`/`reason_detail`. States are `received`, `rejected`, `accepted`,
`applied`, `failed`, `unknown`. `applied` requires the adapter's authoritative
same-target read-back (or, for a control answer, the backend confirming it
consumed the answer).

Validation order is contractual: login/source generation → target references →
backend revision → authorization → dispatch. A rejection never touches the
backend. A retry with the same `request_id` and parameters returns the original
record; the same id with different parameters is refused with
`not_authorized/duplicate_request` and never overwrites it.

### GetAction(request_id: s) -> a{sv}

Returns the stored record; after 10 minutes past the terminal state it fails
with `request_expired`.

### GetDiagnostics() -> a{sv}

`service_ready`, `backends` (`aa{sv}`: `backend_id`, `domain`, `state`,
`missing_interfaces`, `version_probe`, `last_snapshot_at`,
`capability_off_reason`, `source_generation`, `revision`) and `metrics`
(`as`, rendered `name{labels} value` lines). Contains no account, network,
stream, volume or credential data.

## Signals

| signal | payload | when |
| --- | --- | --- |
| `Delta(a{sv})` | protocol version, domain/backend/generations, revision, health, `resources` (`aa{sv}`), `removed` (`a(ss)`), `changed_fields` (`as`), optional `capabilities`, cursor, observed-at | one projection change |
| `ResyncRequired(a{sv})` | domain, backend, source generation, `reason_code`, `reason_detail` | gap, stale cursor, generation change or queue overflow |
| `Unsubscribed(a{sv})` | `subscription_id` | after a successful `Unsubscribe`, to that connection |
| `Heartbeat(a{sv})` | `observed_at`, `interval_s` | every 10 s |

A consumer that sees no heartbeat for 30 s must treat the service as
unavailable and re-read.

## Errors

D-Bus error name: `org.luwe.Services.Error.<reason_code>`. Body: JSON with
`reason_code`, optional `reason_detail`, `message_key`, plus non-sensitive
fields. Codes: `unauthenticated`, `not_authorized`, `authorization_unavailable`,
`credentials_required`, `unsupported`, `invalid_purpose`, `backend_unavailable`,
`backend_incompatible`, `stale_revision`, `target_gone`, `challenge_expired`,
`busy`, `resource_limit`, `protocol_mismatch`, `resync_required`,
`request_expired`, `failed`, `unknown`, `service_unavailable`.

Details: `backend_timeout`, `terminal_timeout`, `source_changed`,
`login_changed`, `user_cancelled`, `consumer_limit`, `subscription_limit`,
`snapshot_too_large`, `delta_buffer_overflow`, `delta_gap`, `cursor_expired`,
`not_owned`, `wrong_direction`, `pairing_input_required`, `invalid_field`,
`duplicate_request`, `unspecified`.

Only a delta queue that would exceed 1 MiB reports `delta_buffer_overflow`; a
revision gap is `delta_gap`, and a stale/foreign cursor is `cursor_expired` or
`source_changed`.

## Limits

- 2 consumer processes per login context, counted by `(pid, process_start_time)`;
  several bus names of one process share one slot.
- 16 subscriptions per consumer per login context.
- 8 shared backend I/O slots, at most 4 per backend; no free slot is `busy`
  immediately, never a queue.
- 4 MiB encoded snapshot per domain; 1 MiB queued deltas per subscription.
- Action records are queryable for 10 minutes after a terminal state.
- Adapters must accept or reject within 5 s; a dispatched action with no terminal
  state after 30 s becomes `unknown`.
