# Design clause → code → test map

Frozen design: `tsic/lume-design@ac8715bf379983d5022943c04a3f70074f78de2c`, `luwe-services/`. This is a
navigation map, not a CI receipt; run the named test for evidence at a specific
commit.

| Design clause | Code owner | Named test | Delivery entry |
| --- | --- | --- | --- |
| M-5 context key, per-login projections | `src/service.rs::ServiceCore::bundle_for`, `LoginContext` | `tests/service.rs::a_login_context_holds_at_most_two_consumer_processes` | service process |
| M-5 caller → graphical logind session | `src/daemon.rs::LogindResolver`, `caller_from_session`, `session_uid` | `tests/resolver.rs::an_active_graphical_user_session_with_matching_uid_is_accepted`, `::a_wayland_session_without_a_display_name_is_accepted`, `::a_top_level_uid_is_ignored_for_admission`, `::a_user_property_that_is_not_a_uid_object_path_pair_is_refused`, `::a_user_uid_that_is_not_a_uint32_is_refused`, `::a_user_uid_above_u32_is_refused_without_truncation` and rejection cases | every endpoint call |
| M-5 consumer grace and next-connect refetch | `src/service.rs::ServiceCore::tick` | `tests/service.rs::idle_grace_clears_the_context_and_a_reconnect_refetches_everything` | timer loop |
| M-5 consumer slots by `(pid, start_time)`, all bus names | `src/service.rs::attach_consumer`, `release_bus_name` | `tests/service.rs::one_process_with_two_bus_names_uses_one_slot_and_releases_cleanly` | endpoint/presence |
| M-5 normal shutdown ordering | `src/service.rs::ServiceCore::shutdown` | `tests/actions.rs::shutdown_cancels_undispatched_and_orphans_dispatched`; SIGTERM path in `tests/bus.rs` | SIGTERM/SIGINT |
| M-5 bounded backend I/O | `src/service.rs::IoLimiter` | `tests/service.rs::an_exhausted_io_slot_returns_busy_without_calling_the_adapter` | every backend read/write |
| C-94 bootstrap negotiation | `src/daemon.rs::negotiate_response` | `tests/adapters.rs::bootstrap_negotiates_version_one_and_refuses_other_majors` | session bus name |
| C-94 domain/backend mapping | `src/protocol.rs::DOMAIN_BACKENDS` | `tests/adapters.rs::registry_covers_every_domain_with_the_designed_backend` | snapshots |
| C-94 revisions, generations, cursors | `src/projection.rs::Projection` | `tests/projection.rs::new_source_generation_restarts_at_one_and_drops_old_resources`, `::no_replay_buffer_means_any_other_revision_is_a_gap` | snapshots/deltas |
| C-94 multi-resource delta and no-op revision | `src/projection.rs::commit` | `tests/projection.rs::a_commit_with_several_changes_carries_every_changed_resource`, `::repeated_identical_snapshot_does_not_advance_the_revision` | `Delta` |
| C-94 explicit missing values | `src/model.rs::resource_map` | `tests/adapters.rs::a_null_field_is_encoded_as_missing_fields_not_an_empty_string` | snapshots/deltas |
| C-94 delta contract fields | `src/model.rs::delta_map` | `tests/adapters.rs::delta_map_carries_protocol_health_and_every_changed_resource` | `Delta` |
| C-94 live refresh and two-consumer consistency | `src/daemon.rs::spawn_background`, `refresh_session`; `src/service.rs::subscribe` | `tests/bus.rs::two_consumer_processes_see_the_same_revision_deltas_and_quotas`, `tests/service.rs::both_consumers_get_the_same_revision_and_value_on_a_delta`, `::every_contract_domain_pair_gives_two_consumers_the_same_revision`, `examples/dual_consumer.rs` | supervisor timer |
| C-94 client state machine | `src/client.rs::SubscriptionState` | `tests/client.rs` (9 cases: consecutive, gap, foreign, duplicate, resync, heartbeat, initial-heartbeat timeout, restart, resources/capabilities) | Shell/Settings |
| C-95 health and independent failure | `src/service.rs::commit_refresh` | `tests/service.rs::successful_read_is_online_and_a_later_failure_is_stale`, `::one_failed_backend_does_not_change_the_other` | snapshot/diagnostics |
| C-95 capabilities only when authorized | `src/service.rs::gated_capabilities` | `tests/service.rs::shared_write_capabilities_stay_closed_without_a_proven_route`, `::login_scoped_stream_writes_stay_open_on_a_healthy_audio_backend` | snapshots |
| C-95 PPD/UPower facts | `src/adapters/properties.rs` | `tests/adapters.rs::power_profiles_reads_the_current_and_available_profiles`, `::upower_battery_and_line_power_facts_are_projected` | D-Bus |
| C-96 purpose table, validation, idempotency, timers | `src/actions_service.rs`, `src/actions.rs` | `tests/actions.rs` (25 cases, including `::a_pair_cancellation_overrides_one_failed_result_and_stays_terminal`) | `SubmitAction` |
| C-96 CLI scope is not authorization | `src/protocol.rs::derived_scope`, `src/actions_service.rs::validate` | `tests/actions.rs::client_scope_cannot_skip_the_authorization_boundary` | `SubmitAction` |
| C-97 consumer/subscription quotas | `src/service.rs::attach_consumer`, `subscribe` | `tests/service.rs::subscription_quota_is_per_consumer_and_released_with_the_bus_name`, bus integration quota round | endpoint |
| C-97 encoded size limits | `src/model.rs::encoded_len`, `src/service.rs::snapshot_too_large` | `tests/service.rs::one_oversized_snapshot_is_refused_by_the_encoded_size`, `tests/subscriptions.rs::only_an_oversized_queue_reports_delta_buffer_overflow` | endpoint/signals |
| C-97 diagnostics and metrics | `src/service.rs::diagnostics`, `metrics` | `tests/service.rs::diagnostics_and_metrics_are_redacted_and_locate_the_backend` | `GetDiagnostics` |
| C-98 network dual target and device array | `src/adapters/network.rs`, `src/actions_service.rs` | `tests/actions.rs::network_disconnect_requires_exactly_one_active_connection`, `tests/adapters.rs::network_active_connection_decodes_the_device_array`, `tests/backend_execute.rs::network_disconnect_execute_needs_only_the_target_to_leave`, `::network_disconnect_execute_never_claims_an_unread_back_result` | NM D-Bus |
| C-98 audio ownership, mute, route direction | `src/adapters/audio.rs`, `src/actions_service.rs` | `tests/adapters.rs::audio_projects_only_streams_owned_by_the_calling_login`, `tests/actions.rs::mute_is_a_boolean_and_does_not_use_the_volume_check`, `::route_requires_the_same_direction`, `tests/backend_execute.rs::audio_route_execute_needs_the_authoritative_default`, `tests/adapters.rs::audio_missing_volume_and_mute_are_null` | PipeWire/logind |
| C-99 volume mount/unmount | `src/adapters/udisks.rs` | `tests/adapters.rs::udisks_reads_labels_and_types_from_block_and_mounts_from_mount_points`, `::an_encrypted_volume_is_not_mountable`, `tests/backend_execute.rs::udisks_unmount_execute_uses_the_mount_readback` | UDisks2 |
| C-100 Bluetooth challenge lifecycle | `src/adapters/bluez.rs` | `bluez.rs` unit tests: `::confirmation_completes_only_after_the_agent_reply_is_delivered`, `::timed_out_confirmation_never_delivers_a_late_success`, `::selected_success_then_timeout_never_reaches_bluez`, `::authorization_cancel_queues_the_original_pair_while_the_reply_is_pending`, `::agent_cancel_and_release_queue_the_original_pair`, `::challenge_ttl_queues_the_original_pair`, `::a_new_challenge_replaces_the_previous_one_for_the_device`, `::unknown_or_foreign_device_is_target_gone`; `tests/service.rs::a_pair_cancelled_during_execution_stays_user_cancelled`, `::a_cancellation_after_a_failed_pair_result_still_wins` | BlueZ agent |
| ADR-004 option A permit boundary | `src/actions_service.rs::Authorization`, `DenyAll` | `tests/actions.rs::unproven_backend_records_rejection_and_returns_the_error`, `tests/service.rs::system_write_is_closed_without_a_proven_subject_binding` | every shared write |
| ADR-005 option D packaging | `packaging/arch/PKGBUILD` | testing-AUR VCS package from `main`; baseline core dependency ALA snapshot and exact lock are recorded in the release manifest | package |

## Runtime entry points

- `luwe-services` → `src/main.rs` → `luwe_services::daemon::run`.
- Session-bus activation: `packaging/dbus/org.luwe.Services.service`,
  `packaging/dbus/org.luwe.Services1.service`.
- User supervisor: `packaging/systemd/luwe-services.service` (start limit in
  `[Unit]`).
- Package: `packaging/arch/PKGBUILD` (VCS source, `cargo build --release`).
- Diagnostics probe: `src/bin/consumer_probe.rs`.
- Dual-consumer example: `examples/dual_consumer.rs` (`cargo run --example dual_consumer --locked`).
