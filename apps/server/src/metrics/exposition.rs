//! 固定基数的 Prometheus 文本指标

use super::{BackupSnapshot, Requests, backup_snapshot, process};
use std::{fmt::Write, time::Duration};
use tunnel_session::RelayProtocol;
use tunnel_session::metrics::{WORK_WAIT_BUCKETS_MS, WorkSnapshot};
use tunnel_storage::PublicKind;

/// 将同一轮采集的网关状态和进程信息序列化为 Prometheus 抓取文本
pub(super) async fn render(requests: &Requests) -> String {
    let (metrics, native, process, backup) = tokio::join!(
        requests.state.runtime_metrics(),
        requests.native.metrics(),
        tokio::time::timeout(Duration::from_secs(1), process::Snapshot::read()),
        backup_snapshot(requests),
    );
    let process = process.unwrap_or_default();
    let runtime = tokio::runtime::Handle::current().metrics();
    let mut output = String::with_capacity(4096);
    let mut push = |name: &str, kind: &str, help: &str, value: u64| {
        // 向 String 格式化整数不会失败，指标名和说明均为固定文本
        let _ = writeln!(
            output,
            "# HELP xigexb_tunnel_{name} {help}\n# TYPE xigexb_tunnel_{name} {kind}\nxigexb_tunnel_{name} {value}"
        );
    };
    for (name, help, value) in [
        (
            "providers_online",
            "Providers with a live control connection.",
            metrics.online_providers as u64,
        ),
        (
            "work_pending",
            "Work tickets awaiting a provider connection.",
            metrics.pending_work as u64,
        ),
        (
            "routes_observed",
            "Routes with an in-memory traffic record.",
            metrics.observed_routes as u64,
        ),
        (
            "sessions_active",
            "Active sessions handled by the gateway.",
            metrics.active_sessions,
        ),
        (
            "runtime_tasks_alive",
            "Active tasks in the gateway Tokio runtime.",
            runtime.num_alive_tasks() as u64,
        ),
        (
            "runtime_global_queue_depth",
            "Scheduled tasks waiting in the global Tokio queue.",
            runtime.global_queue_depth() as u64,
        ),
        (
            "native_tcp_listeners",
            "Active native TCP listeners.",
            native.tcp_listeners as u64,
        ),
        (
            "native_udp_listeners",
            "Active native UDP listeners.",
            native.udp_listeners as u64,
        ),
        (
            "native_tcp_slots_available",
            "Available native TCP forwarding permits.",
            native.tcp_slots_available as u64,
        ),
        (
            "native_udp_slots_available",
            "Available native UDP forwarding permits.",
            native.udp_slots_available as u64,
        ),
        (
            "native_tcp_slots_limit",
            "Native TCP forwarding permit limit.",
            native.tcp_slots_limit as u64,
        ),
        (
            "native_udp_slots_limit",
            "Native UDP forwarding permit limit.",
            native.udp_slots_limit as u64,
        ),
        (
            "public_listener_groups_active",
            "Active public HTTP, HTTPS passthrough and TCPMUX listener groups.",
            [PublicKind::Http, PublicKind::Https, PublicKind::Tcpmux]
                .into_iter()
                .filter(|kind| requests.public.listens(*kind))
                .count() as u64,
        ),
        (
            "issuer_expiry_timestamp_seconds",
            "Active device issuing chain expiration as a Unix timestamp.",
            requests.state.issuer.expires_at().max(0) as u64,
        ),
        (
            "udp_sessions_active",
            "Active UDP sessions handled by the gateway.",
            metrics.active_udp_sessions,
        ),
    ] {
        push(name, "gauge", help, value);
    }
    for (name, help, value) in [
        (
            "upload_bytes_total",
            "Upload bytes forwarded by the gateway.",
            metrics.upload_bytes,
        ),
        (
            "download_bytes_total",
            "Download bytes forwarded by the gateway.",
            metrics.download_bytes,
        ),
        (
            "upload_datagrams_total",
            "Upload datagrams forwarded by the gateway.",
            metrics.upload_datagrams,
        ),
        (
            "download_datagrams_total",
            "Download datagrams forwarded by the gateway.",
            metrics.download_datagrams,
        ),
        (
            "audit_events_dropped_total",
            "Audit events discarded when the buffer was full.",
            metrics.dropped_audit_events,
        ),
    ] {
        push(name, "counter", help, value);
    }
    for (name, help, value) in [
        (
            "process_resident_memory_bytes",
            "Resident memory of the gateway process.",
            process.resident_bytes,
        ),
        (
            "process_open_fds",
            "Open file descriptors in the gateway process.",
            process.open_fds,
        ),
        (
            "process_max_fds",
            "Soft limit of file descriptors in the gateway process.",
            process.max_fds,
        ),
    ] {
        if let Some(value) = value {
            push(name, "gauge", help, value);
        }
    }
    if let Some(checkpoint) = requests.state.db.sqlite_checkpoint_snapshot() {
        render_sqlite_checkpoint(&mut push, checkpoint);
    }
    render_backup(&mut push, backup);
    render_work(&mut output, requests.state.work_metrics.snapshot());
    render_relay_work(&mut output, &requests.state);
    output
}

fn render_backup(push: &mut impl FnMut(&str, &str, &str, u64), backup: Option<BackupSnapshot>) {
    push(
        "backup_catalog_available",
        "gauge",
        "Whether the backup catalog was read successfully.",
        u64::from(backup.is_some()),
    );
    let Some(backup) = backup else { return };
    for (name, help, value) in [
        (
            "backup_schedule_enabled",
            "Whether scheduled backups are enabled.",
            u64::from(backup.scheduled),
        ),
        (
            "backup_storage_configured",
            "Whether the object storage destination for new backups is configured.",
            u64::from(backup.storage_configured),
        ),
        (
            "backup_running",
            "Whether a backup is in progress.",
            u64::from(backup.running),
        ),
        (
            "backup_last_success_timestamp_seconds",
            "Snapshot start time of the most recent successful backup, or zero.",
            backup.last_success,
        ),
        (
            "backup_last_attempt_failed",
            "Whether the most recent finished backup failed.",
            u64::from(backup.last_failed),
        ),
    ] {
        push(name, "gauge", help, value);
    }
    if let Some(value) = backup.last_duration {
        push(
            "backup_last_attempt_duration_seconds",
            "gauge",
            "Duration of the most recent finished backup in this process.",
            value,
        );
    }
}

fn render_sqlite_checkpoint(
    push: &mut impl FnMut(&str, &str, &str, u64),
    checkpoint: tunnel_storage::maintenance::CheckpointSnapshot,
) {
    if let Some(sample) = checkpoint.sample {
        for (name, help, value) in [
            (
                "sqlite_wal_log_pages",
                "WAL pages observed by the last passive checkpoint.",
                Some(sample.log_pages),
            ),
            (
                "sqlite_wal_checkpointed_pages",
                "WAL pages checkpointed as of the last sample.",
                Some(sample.checkpointed_pages),
            ),
            (
                "sqlite_wal_pending_pages",
                "WAL pages still pending in the last sample.",
                Some(sample.pending_pages()),
            ),
            (
                "sqlite_wal_bytes",
                "WAL file size in bytes observed after the last passive checkpoint.",
                sample.wal_bytes,
            ),
            (
                "sqlite_wal_sample_age_seconds",
                "Age of the last successful WAL checkpoint sample.",
                checkpoint.sample_age_seconds,
            ),
            (
                "sqlite_wal_observed_backlog_seconds",
                "Seconds since the first sample of the current observed WAL backlog.",
                Some(checkpoint.observed_backlog_seconds),
            ),
        ] {
            if let Some(value) = value {
                push(name, "gauge", help, value);
            }
        }
    }
    for (name, help, value) in [
        (
            "sqlite_wal_checkpoint_skipped_total",
            "Checkpoint cycles skipped because local write capacity was occupied.",
            checkpoint.skipped,
        ),
        (
            "sqlite_wal_checkpoint_busy_total",
            "Checkpoint attempts deferred by a SQLite checkpoint lock.",
            checkpoint.busy,
        ),
        (
            "sqlite_wal_checkpoint_failed_total",
            "Checkpoint attempts returning an unexpected failure.",
            checkpoint.failed,
        ),
    ] {
        push(name, "counter", help, value);
    }
}

fn render_work(output: &mut String, stats: WorkSnapshot) {
    let name = "xigexb_tunnel_work_bind_duration_seconds";
    let _ = writeln!(
        output,
        "# HELP {name} Time from queuing to binding a provider work connection."
    );
    let _ = writeln!(output, "# TYPE {name} histogram");
    let mut count = 0_u64;
    for (index, samples) in stats.buckets.into_iter().enumerate() {
        count = count.saturating_add(samples);
        match WORK_WAIT_BUCKETS_MS.get(index) {
            Some(millis) => {
                let label = Duration::from_millis(*millis).as_secs_f64();
                let _ = writeln!(output, "{name}_bucket{{le=\"{label}\"}} {count}");
            }
            None => {
                let _ = writeln!(output, "{name}_bucket{{le=\"+Inf\"}} {count}");
            }
        }
    }
    let sum = Duration::from_micros(stats.bound_micros).as_secs_f64();
    let _ = writeln!(output, "{name}_sum {sum}\n{name}_count {count}");
    let failure = "xigexb_tunnel_work_wait_unsuccessful_total";
    let _ = writeln!(
        output,
        "# HELP {failure} Unsuccessful waits and rejected work dispatches."
    );
    let _ = writeln!(output, "# TYPE {failure} counter");
    for (reason, value) in [
        ("timeout", stats.timed_out),
        ("closed", stats.closed),
        ("cancelled", stats.cancelled),
        ("queue_rejected", stats.queue_rejected),
    ] {
        let _ = writeln!(output, "{failure}{{reason=\"{reason}\"}} {value}");
    }
}

fn render_relay_work(output: &mut String, state: &tunnel_session::State) {
    let waiting = "xigexb_tunnel_relay_waiting_work_streams";
    let bound = "xigexb_tunnel_relay_bound_work_streams";
    let yamux = "xigexb_tunnel_relay_yamux_carriers";
    let _ = writeln!(
        output,
        "# HELP {waiting} Authenticated relay streams waiting to receive a work ticket.\n# TYPE {waiting} gauge"
    );
    let _ = writeln!(
        output,
        "# HELP {bound} Relay streams holding a bound work ticket.\n# TYPE {bound} gauge"
    );
    let _ = writeln!(
        output,
        "# HELP {yamux} Established Yamux carriers for provider work streams.\n# TYPE {yamux} gauge"
    );
    for protocol in RelayProtocol::ALL {
        if !state.relay_protocols.contains(protocol) {
            continue;
        }
        let metrics = state.work_metrics.relay.snapshot(protocol);
        let label = protocol.name();
        let _ = writeln!(
            output,
            "{waiting}{{protocol=\"{label}\"}} {}",
            metrics.waiting
        );
        let _ = writeln!(output, "{bound}{{protocol=\"{label}\"}} {}", metrics.bound);
        if protocol != RelayProtocol::Quic {
            let _ = writeln!(
                output,
                "{yamux}{{protocol=\"{label}\"}} {}",
                metrics.yamux_carriers
            );
        }
    }
}
