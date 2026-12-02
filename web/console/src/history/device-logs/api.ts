import { ApiError, api, projectRequest } from '../../api'

export type LogCursor = string | number
export type DeviceLog = {
  cursor: LogCursor
  happened_at: number
  occurred_at: number
  event: string
  level: 'info' | 'warn' | 'error'
  dropped: number
}

export type DeviceLogPage = {
  items: DeviceLog[]
  oldest_cursor: LogCursor | null
  latest_cursor: LogCursor | null
  has_more: boolean
  retained_dropped: number
  pruned_since_after: string
}

export type DeviceLogHistory = Pick<DeviceLogPage, 'items' | 'retained_dropped'> & {
  total: number
  page: number
  page_size: number
}

export function deviceLogHistory(
  device: string,
  filters: { keyword: string; level: string; page: number; pageSize: number },
  signal: AbortSignal,
) {
  const params = new URLSearchParams({ page: String(filters.page), page_size: String(filters.pageSize) })
  if (filters.keyword) params.set('keyword', filters.keyword)
  if (filters.level) params.set('level', filters.level)
  return api<DeviceLogHistory>('/clients/' + encodeURIComponent(device) + '/logs?' + params, 'GET', undefined, signal)
}

export function deviceLiveLogs(device: string, after: LogCursor | undefined, signal: AbortSignal) {
  const params = new URLSearchParams({ limit: '100' })
  if (after !== undefined) params.set('after', String(after))
  return api<DeviceLogPage>('/clients/' + encodeURIComponent(device) + '/logs?' + params, 'GET', undefined, signal)
}

export async function downloadDeviceLogs(device: string, signal: AbortSignal) {
  const project = projectRequest()
  const request = AbortSignal.any([signal, project.signal, AbortSignal.timeout(30_000)])
  const response = await fetch('/api/v1/clients/' + encodeURIComponent(device) + '/logs.jsonl', {
    headers: project.headers,
    signal: request,
  })
  if (!response.ok) {
    const payload = await response.json().catch(() => null) as { error?: string } | null
    throw new ApiError(response.status, payload?.error ?? '设备日志下载失败')
  }
  const data = await response.blob()
  request.throwIfAborted()
  const url = URL.createObjectURL(data)
  const link = document.createElement('a')
  link.href = url
  link.download = `device-${device}-logs.jsonl`
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
