import { api } from '../api'
import { formatDateTime } from '../display/date-time'

export type ActivitySecurityAction = 'allow' | 'deny'
export type ActivityStatus = 'connecting' | 'connected' | 'closed' | 'blocked' | 'failed'
export type ActivityRow = {
  id: string
  owner?: string | null
  mapping_path?: string | null
  mapping_label?: string | null
  mapping_kind?: string | null
  transport?: string | null
  public_route?: string | null
  endpoint_id?: string | null
  endpoint_label?: string | null
  endpoint_path?: string | null
  route_mode?: 'endpoint_direct' | 'server_relay' | '' | null
  provider?: string | null
  provider_label?: string | null
  visitor?: string | null
  visitor_label?: string | null
  target?: string | null
  source_ip: string
  source_port?: number | null
  source_address?: string | null
  ip_country?: string | null
  ip_region?: string | null
  ip_isp?: string | null
  ip_asn?: string | null
  security_group_id?: string | null
  security_group_name?: string | null
  security_action?: ActivitySecurityAction | null
  security_rule_index?: number | null
  security_rule_cidr?: string | null
  security_rule_action?: ActivitySecurityAction | null
  security_protocol?: string | null
  security_port_start?: number | null
  security_port_end?: number | null
  started_at: number
  established_at?: number | null
  disconnected_at?: number | null
  duration_ms?: number | null
  bytes_up?: string | null
  bytes_down?: string | null
  datagrams_up?: string | null
  datagrams_down?: string | null
  status: ActivityStatus
  close_reason?: string | null
}
export type ActivityPage = { rows: ActivityRow[]; items?: ActivityRow[]; total: number; page: number; page_size: number; has_more: boolean }
export type ActivityQuery = {
  source_ip?: string
  cidr?: string
  from?: number
  until?: number
  security_action?: ActivitySecurityAction
  status?: ActivityStatus
  mapping_path?: string
  endpoint_id?: string
  route_mode?: 'endpoint_direct' | 'server_relay' | 'unreported'
  security_group_id?: string
  page_size: number
  page?: number
}

export function loadActivity(query: ActivityQuery, signal?: AbortSignal) {
  const params = new URLSearchParams({ page: String(query.page ?? 1), page_size: String(query.page_size) })
  if (query.source_ip) params.set('source_ip', query.source_ip)
  if (query.cidr) params.set('source_cidr', query.cidr)
  if (query.security_action) params.set('security_action', query.security_action)
  if (query.status) params.set('status', query.status)
  if (query.mapping_path) params.set('mapping_path', query.mapping_path)
  if (query.endpoint_id) params.set('endpoint_id', query.endpoint_id)
  if (query.route_mode) params.set('route_mode', query.route_mode)
  if (query.security_group_id) params.set('security_group_id', query.security_group_id)
  if (query.from != null) params.set('from', String(query.from))
  if (query.until != null) params.set('to', String(query.until))
  return api<ActivityPage>('/history/activities?' + params, 'GET', undefined, signal)
}

export function activityDateTime(value: number | null | undefined) {
  return formatDateTime(value, 'milliseconds')
}
