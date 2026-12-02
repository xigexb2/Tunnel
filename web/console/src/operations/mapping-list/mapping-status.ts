import type { Mapping } from '../../api'

export const mappingStatuses = {
  pending: { label: '待启用', color: 'orange' },
  draining: { label: '排空中', color: 'orange' },
  disabled: { label: '已停用' },
  failed: { label: '监听失败', color: 'orange' },
  enabled: { label: '已启用', color: 'green' },
  listening: { label: '监听中', color: 'green' },
} as const

export function mappingStatus(row: Mapping, observedAt?: number | null): keyof typeof mappingStatuses {
  if (!row.enabled && (row.config_state === 'pending' || row.config_state === 'committed')) return 'pending'
  if (!row.enabled && row.drain_until != null && row.drain_until * 1000 > (observedAt ?? Date.now())) return 'draining'
  if (!row.enabled) return 'disabled'
  if (row.listening === false) return 'failed'
  return row.port == null ? 'enabled' : 'listening'
}
