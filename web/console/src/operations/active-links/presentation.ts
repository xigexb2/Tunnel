/** 活动业务链路的类型名称和区间速率计算。 */

import type { ActiveLink } from './api'

export const linkKinds = [
  { value: 'native_tcp', label: '原生 TCP' },
  { value: 'native_udp', label: '原生 UDP' },
  { value: 'stcp', label: 'STCP' },
  { value: 'sudp', label: 'SUDP' },
  { value: 'xtcp_relay', label: 'XTCP 中继' },
  { value: 'xtcp_direct', label: 'XTCP 直连' },
  { value: 'public_ws', label: 'WebSocket' },
  { value: 'public_wss', label: 'WebSocket TLS' },
  { value: 'public_http', label: 'HTTP 路由' },
  { value: 'public_https', label: 'HTTPS 路由' },
  { value: 'public_tls', label: 'TLS 透传' },
  { value: 'tcp_mux', label: 'TCP 多路复用' },
  { value: 'ssh', label: 'SSH' },
]

export const linkKind = (kind: string) => linkKinds.find(item => item.value === kind)?.label ?? kind.toUpperCase()
export const isPublicLink = (link: ActiveLink) => link.public_route ?? link.kind.startsWith('public_')

export type LinkSample = { time: number; up: ActiveLink['bytes_up']; down: ActiveLink['bytes_down'] }
export type LinkSpeed = { up?: bigint; down?: bigint }

/** 按两次服务端快照的时间差计算速率，大计数保留整数精度。 */
export function linkSpeed(link: ActiveLink, time: number, previous?: LinkSample): LinkSpeed {
  const elapsed = previous && Math.round(time - previous.time)
  if (!previous || !elapsed || elapsed <= 0) return {}
  return {
    up: rate(link.bytes_up, previous.up, elapsed),
    down: rate(link.bytes_down, previous.down, elapsed),
  }
}

function rate(next: number | string, previous: number | string, elapsed: number) {
  try {
    const difference = BigInt(next) - BigInt(previous)
    if (difference >= 0n) return difference * 1000n / BigInt(elapsed)
  } catch {
    // 快照缺失或计数无法解析时，界面保留缺失值。
  }
}
