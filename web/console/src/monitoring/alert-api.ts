import { api } from '../api'
import type { EventKind } from '../notifications/api'
import { clientMetrics } from '../notifications/rule-policy'

export const runtimeEvents: EventKind[] = [
  'gateway_access_failure_rate', 'gateway_active_sessions', 'gateway_traffic_rate', 'relay_unavailable',
  'gateway_traffic_volume', 'gateway_cpu_usage', 'gateway_memory_usage', 'gateway_disk_usage',
  ...clientMetrics,
]
export type AlertEventStatus = 'firing' | 'resolved'
export type AlertEventSeverity = 'info' | 'warning' | 'critical'
export type AlertEvent = {
  id: string
  rule_id: string
  rule_name: string
  event_type: EventKind
  resource: string
  resource_name?: string | null
  severity: AlertEventSeverity
  status: AlertEventStatus
  title: string
  body: string
  occurred_at: number
  active_since: number
  duration_secs: number | null
}
type AlertEventPage = { events: AlertEvent[]; total: number; page: number; page_size: number }

export function alertEvents(
  filter: { since: number; severity?: AlertEventSeverity; status?: AlertEventStatus; rule_id?: string; keyword?: string },
  page: number, pageSize: number, signal: AbortSignal,
) {
  const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) })
  for (const [name, value] of Object.entries(filter)) {
    if (value !== undefined && value !== '') params.set(name, String(value))
  }
  return api<AlertEventPage>('/operations/alert-events?' + params, 'GET', undefined, signal)
}
