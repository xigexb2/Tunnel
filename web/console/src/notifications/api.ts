import { api } from '../api'

export type ChannelKind = 'dingtalk' | 'wecom' | 'feishu' | 'webhook' | 'email'
export type Channel = { id: string; name: string; kind: ChannelKind; enabled: boolean; revision: number }
export type EventKind = 'device_offline' | 'certificate_expiry' | 'job_failed'
  | 'gateway_certificate_expiry' | 'gateway_rotation_failed' | 'database_unavailable' | 'mapping_apply_failed' | 'p2p_fallback'
  | 'route_quota_threshold' | 'native_target_unhealthy' | 'flow_collection_delayed'
export type Rule = {
  id: string; name: string; event_type: EventKind; severity: string; resource: string | null
  channel_ids: string[]; enabled: boolean; fire_after_secs: number; recover_after_secs: number
  mute_until: number; revision: number
}
export type Alert = {
  id: string; resource: string; event_type: EventKind; severity: string; status: string
  changed_at: number; suppressed: number
}
export type Delivery = {
  id: string; channel_id: string; channel_name: string; event_type: EventKind | 'channel_test'; status: string; attempts: number
  max_attempts: number; created_at: number; next_at: number; elapsed_ms: number | null; result_code: string | null
}
export const channelLabels: Record<ChannelKind, string> = {
  dingtalk: '钉钉', wecom: '企业微信', feishu: '飞书', webhook: 'Webhook', email: 'SMTP 邮件',
}
export const eventLabels: Record<EventKind | 'channel_test', string> = {
  device_offline: '设备离线', certificate_expiry: '设备证书到期', job_failed: '定时任务失败',
  gateway_certificate_expiry: '网关证书到期', gateway_rotation_failed: '网关轮换失败', channel_test: '渠道测试',
  database_unavailable: '数据库不可用', mapping_apply_failed: '原生映射监听失败',
  p2p_fallback: 'XTCP 直连回落', route_quota_threshold: '映射硬配额阈值',
  native_target_unhealthy: '原生映射目标健康异常', flow_collection_delayed: '流量统计积压',
}
export const severityOptions = [
  { value: 'info', label: '提示' }, { value: 'warning', label: '警告' }, { value: 'critical', label: '严重' },
]
export const phaseLabels: Record<string, string> = {
  queued: '等待发送', sending: '发送中', retry_wait: '等待重试', succeeded: '接收端已确认',
  failed: '失败', uncertain: '结果需核对', suppressed: '已抑制', cancelled: '已取消',
  pending: '等待阈值', firing: '告警中', resolved: '已恢复', active: '告警中',
}
export const when = (seconds: number) => seconds > 0 ? new Date(seconds * 1000).toLocaleString('zh-CN') : '—'
export const channels = () => api<{ enabled: boolean; channels: Channel[] }>('/notification-channels')
export const rules = () => api<{ rules: Rule[] }>('/alert-rules')
export const activity = () => Promise.all([
  api<{ alerts: Alert[] }>('/alerts'), api<{ deliveries: Delivery[] }>('/notification-deliveries?limit=100'),
])
export const enqueue = (path: string) => api<{ operation_id: string }>(path, 'POST')
