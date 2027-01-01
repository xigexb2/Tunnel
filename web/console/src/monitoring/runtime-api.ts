import { api } from '../api'

export type RuntimeSample = {
  sampled_at_ms: number
  uptime_seconds: number
  health: 'ready' | 'degraded'
  database_ready: boolean
  resources: {
    cpu_percent: number | null
    memory_used_bytes: number | null
    memory_total_bytes: number | null
    process_cpu_percent: number | null
    process_memory_bytes: number | null
  }
  gateway: {
    online_devices: number
    online_providers: number
    active_sessions: number
    active_udp_sessions: number
    pending_work: number
    observed_routes: number
    upload_bytes: string
    download_bytes: string
    endpoint_total: number
    endpoint_online: number
    endpoint_offline: number
    endpoint_disabled: number
    endpoint_upload_bytes: string
    endpoint_download_bytes: string
    endpoint_traffic_available: boolean
  }
  throughput: {
    upload_bytes_per_second: number | null
    download_bytes_per_second: number | null
    trend: { at_ms: number; upload_bytes_per_second: number | null; download_bytes_per_second: number | null }[]
    bucket_seconds: number
  }
  requests: {
    total: number
    success: number
    client_errors: number
    server_errors: number
    avg_ms: number | null
    p50_ms: number | null
    p95_ms: number | null
    p99_ms: number | null
    peak_ms: number | null
    histogram: { upper_ms: number | null; count: number }[]
    statuses: { status: number; count: number }[]
    trend: { at_ms: number; requests: number; client_errors: number; server_errors: number }[]
    bucket_seconds: number
  }
}

export function getRuntime(minutes: number, signal: AbortSignal) {
  return api<RuntimeSample>('/monitoring/runtime?minutes=' + minutes, 'GET', undefined, signal)
}
