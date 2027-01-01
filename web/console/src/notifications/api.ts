import { api } from '../api'
import { formatDateTime } from '../display/date-time'

export type ChannelKind = 'dingtalk' | 'wecom' | 'feishu' | 'webhook' | 'email'
export type Channel = { id: string; name: string; kind: ChannelKind; enabled: boolean; revision: number }
export type EventKind = 'device_offline' | 'certificate_expiry' | 'job_failed'
  | 'endpoint_offline' | 'endpoint_heartbeat_timeout' | 'endpoint_certificate_expiry'
  | 'endpoint_ingress_apply_failed' | 'endpoint_ingress_lease_expired' | 'endpoint_waf_blocked'
  | 'endpoint_security_blocked' | 'endpoint_direct_fallback'
  | 'public_domain_certificate_expiry'
  | 'gateway_certificate_expiry' | 'gateway_rotation_failed' | 'database_unavailable' | 'mapping_apply_failed' | 'p2p_fallback'
  | 'route_quota_threshold' | 'native_target_unhealthy' | 'public_target_unhealthy' | 'flow_collection_delayed'
  | 'gateway_access_failure_rate' | 'gateway_active_sessions' | 'gateway_traffic_rate' | 'relay_unavailable'
  | 'gateway_traffic_volume' | 'gateway_cpu_usage' | 'gateway_memory_usage' | 'gateway_disk_usage'
  | 'client_cpu_usage' | 'client_memory_usage' | 'client_disk_usage'
export type MetricThreshold = { trigger: number; recovery: number; window_secs: number; min_samples: number }
export type RulePolicy = {
  metric: MetricThreshold | null
  certificate_expiry_days?: number
  quiet_hours: { timezone: string; start_minute: number; end_minute: number } | null
  cooldown_secs: number
  group_by: 'resource' | 'rule'
  skip_unsent_recovery: boolean
}
export type Rule = {
  id: string; name: string; event_type: EventKind; severity: string; resource: string | null; resource_name?: string | null
  channel_ids: string[]; enabled: boolean; fire_after_secs: number; recover_after_secs: number
  mute_until: number; revision: number; policy?: RulePolicy
}
export type Alert = {
  id: string; resource: string; resource_name?: string | null; event_type: EventKind; severity: string; status: string
  changed_at: number; suppressed: number
}
export type Delivery = {
  id: string; channel_id: string; channel_name: string; event_type: EventKind | 'channel_test'; status: string; attempts: number
  source: 'fault' | 'recovery' | 'test' | 'manual'
  max_attempts: number; created_at: number; next_at: number; finished_at: number | null
  elapsed_ms: number | null; result_code: string | null
}
export type NotificationBacklog = {
  queued: number; sending: number; retry_wait: number; oldest_active_at: number | null; owner_limit: number
}
export type ChannelDetails = Channel & {
  references: Pick<Rule, 'id' | 'name' | 'enabled'>[]
  recent_deliveries: Delivery[]
}
export type RulePreviewInput = Pick<Rule, 'event_type' | 'severity' | 'resource' | 'channel_ids'>
  & Pick<RulePolicy, 'certificate_expiry_days'>
export type RuleMessagePreview = {
  kind: 'notification' | 'email'; channel_id: string; channel_name: string; title: string; body: string
}
export const channelLabels: Record<ChannelKind, string> = {
  dingtalk: '钉钉', wecom: '企业微信', feishu: '飞书', webhook: 'Webhook', email: 'SMTP 邮件',
}
export const notificationChannelLabel = (kind: string) => Object.hasOwn(channelLabels, kind)
  ? channelLabels[kind as ChannelKind] : '未识别的渠道类型'
export const eventLabels: Record<EventKind | 'channel_test', string> = {
  public_domain_certificate_expiry: '业务域名证书即将到期',
  device_offline: '设备离线', certificate_expiry: '设备证书到期', job_failed: '定时任务失败',
  endpoint_offline: 'Endpoint 离线', endpoint_heartbeat_timeout: 'Endpoint 心跳超时',
  endpoint_certificate_expiry: 'Endpoint 证书到期', endpoint_ingress_apply_failed: 'Endpoint 入口配置应用失败',
  endpoint_ingress_lease_expired: 'Endpoint 入口租约过期', endpoint_waf_blocked: 'Endpoint WAF 拦截异常',
  endpoint_security_blocked: 'Endpoint 安全组拦截异常', endpoint_direct_fallback: 'Endpoint 直连回落到中继',
  client_cpu_usage: '客户端 CPU 使用率', client_memory_usage: '客户端内存使用率', client_disk_usage: '客户端磁盘使用率',
  gateway_certificate_expiry: '网关证书到期', gateway_rotation_failed: '网关轮换失败', channel_test: '渠道测试',
  database_unavailable: '数据库不可用', mapping_apply_failed: '原生映射监听失败',
  p2p_fallback: 'XTCP 改走中继', route_quota_threshold: '映射额度预警',
  native_target_unhealthy: '原生映射目标健康异常', public_target_unhealthy: '业务路由目标健康异常',
  flow_collection_delayed: '流量统计积压',
  gateway_access_failure_rate: '业务工作连接失败率', gateway_active_sessions: '网关活跃会话',
  gateway_traffic_rate: '网关中继速率', relay_unavailable: '工作中继不可用',
  gateway_traffic_volume: '网关中继流量', gateway_cpu_usage: '网关 CPU 使用率',
  gateway_memory_usage: '网关内存使用率', gateway_disk_usage: '网关数据盘使用率',
}
export const severityOptions = [
  { value: 'info', label: '提示' }, { value: 'warning', label: '警告' }, { value: 'critical', label: '严重' },
]
export const phaseLabels: Record<string, string> = {
  queued: '等待发送', sending: '发送中', retry_wait: '等待重试', succeeded: '接收端已确认',
  failed: '失败', uncertain: '结果需核对', suppressed: '已抑制', cancelled: '已取消',
  pending: '确认中', firing: '告警中', resolved: '已恢复', active: '告警中',
}
export const deliverySources: Partial<Record<Delivery['source'], string>> = {
  fault: '故障', recovery: '恢复', manual: '手动重发',
}
export const notificationEventLabel = (event: string) => Object.hasOwn(eventLabels, event)
  ? eventLabels[event as keyof typeof eventLabels] : '未识别的通知事件'
export const notificationPhaseLabel = (phase: string) => Object.hasOwn(phaseLabels, phase)
  ? phaseLabels[phase] : '未识别的状态'
export function deliveryEventLabel(delivery: Delivery) {
  const event = notificationEventLabel(delivery.event_type)
  if (delivery.source === 'test') return event
  const source = Object.hasOwn(deliverySources, delivery.source) ? deliverySources[delivery.source] : '未识别的来源'
  return source ? `${event} · ${source}` : event
}
export const when = (seconds: number) => formatDateTime(seconds)
export const channels = (signal?: AbortSignal) =>
  api<{ enabled: boolean; channels: Channel[] }>('/notification-channels', 'GET', undefined, signal)
export const rules = (signal?: AbortSignal) => api<{ rules: Rule[] }>('/alert-rules', 'GET', undefined, signal)
export const alertInstances = (signal?: AbortSignal) => api<{ alerts: Alert[] }>('/alerts', 'GET', undefined, signal)
export type DeliveryPage = { deliveries: Delivery[]; backlog: NotificationBacklog; total: number; page: number; page_size: number }
export const listDeliveries = (query: URLSearchParams, signal: AbortSignal) =>
  api<DeliveryPage>('/notification-deliveries?' + query, 'GET', undefined, signal)
export const enqueue = (path: string, signal: AbortSignal) => api<{ operation_id: string }>(path, 'POST', undefined, signal)
export const channelDetails = (id: string, signal: AbortSignal) =>
  api<ChannelDetails>('/notification-channels/' + encodeURIComponent(id), 'GET', undefined, signal)
export const previewRule = (input: RulePreviewInput, signal: AbortSignal) =>
  api<{ previews: RuleMessagePreview[] }>('/alert-rules/preview', 'POST', input, signal)
