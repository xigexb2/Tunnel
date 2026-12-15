import type { PublicHealth } from '../public-api'
import { formatCount } from '../../display/quantities'

export const healthLabels: Record<PublicHealth['status'], { title: string; color?: string }> = {
  disabled: { title: '未启用' },
  paused: { title: '已暂停' },
  waiting_for_listener: { title: '等待监听' },
  pending: { title: '待检查', color: 'processing' },
  healthy: { title: '健康', color: 'success' },
  degraded: { title: '探测失败', color: 'warning' },
  unhealthy: { title: '暂停接入', color: 'error' },
}
const healthReasons: Record<NonNullable<PublicHealth['reason']>, string> = {
  timeout: '健康检查超时',
  backend_connection_failed: '无法连接配置的目标',
  invalid_http_response: '目标未返回有效的 HTTP 响应',
  unexpected_http_status: 'HTTP 状态码与预期不符',
  invalid_websocket_upgrade: 'WebSocket 升级握手无效',
  udp_response_mismatch: 'UDP 回包与预期不符',
  tls_handshake_failed: 'TLS 握手或证书校验失败',
  response_too_slow: '响应耗时超过上限',
  body_mismatch: '响应正文缺少必含文本',
  body_forbidden: '响应正文包含禁止文本',
  body_too_large: '读取前 64 KiB 后仍无法判定正文条件',
  invalid_http_body: '响应正文格式无效',
  unsupported_content_encoding: '响应正文编码不受支持',
  recovering: '等待连续成功次数达到恢复阈值',
}
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'short', timeStyle: 'medium' })

export function healthLabel(state: PublicHealth['status']) {
  return Object.hasOwn(healthLabels, state) ? healthLabels[state] : { title: '未知健康状态' }
}

export function healthDetails(health: PublicHealth) {
  if (health.checked_at_ms == null) return undefined
  const details = [`最近检查 ${dateTime.format(health.checked_at_ms)}`]
  if (health.reason) {
    const reason = Object.hasOwn(healthReasons, health.reason) ? healthReasons[health.reason] : '未知探测失败原因'
    details.push(reason)
    if (health.consecutive_failures > 0) details.push(`连续失败 ${formatCount(health.consecutive_failures)} 次`)
  }
  if (health.latency_ms != null) details.push(`耗时 ${formatCount(health.latency_ms)} 毫秒`)
  if (health.consecutive_successes) details.push(`连续成功 ${formatCount(health.consecutive_successes)} 次`)
  if (health.http_status != null) details.push(`HTTP ${health.http_status}`)
  return details.join(' · ')
}
