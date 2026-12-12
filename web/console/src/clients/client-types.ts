/**
 * 定义客户端类型和界面显示名称，供注册与筛选共用。
 * author: xigexb
 * data: 2026-12-12T13:36:30+08:00
 * since: 0.0.2
 */
import type { Client } from '../api'

export type ClientType = 'native' | 'frp' | 'neutrino'

const labels: Record<ClientType, string> = {
  native: '原生客户端',
  frp: 'FRP 客户端',
  neutrino: '中微子穿透客户端',
}

export function clientTypeOptions(types: ClientType[]) {
  return types.map(value => ({ value, label: labels[value] }))
}

export function clientTypeLabel(type: ClientType) {
  return labels[type]
}

export function clientStatus(client: Client) {
  if (!client.protocol_enabled) return { label: '协议已关闭', color: 'warning' }
  return client.online ? { label: '在线', color: 'success' } : { label: '离线', color: undefined }
}
