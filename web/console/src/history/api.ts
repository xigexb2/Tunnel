import { api, ApiError } from '../api'

export type Period = 'minute' | 'hour' | 'day' | 'month'
export type ReportQuery = {
  period: Period
  dimension: 'account' | 'device'
  source: 'relay' | 'direct'
  from: number
  until: number
  owner?: string
  device?: string
}
export type ReportRow = {
  owner: string
  device: string
  bucket: number
  bytes_up: string | null
  bytes_down: string | null
  datagrams_up: string
  datagrams_down: string
  unsettled?: string | null
}
export type Report = { timezone: string; truncated: boolean; rows: ReportRow[] }
export type AuditCategory = 'login' | 'connection' | 'operation'
export type AuditRow = {
  happened_at: number
  id: string
  owner: string
  subject: string
  source_addr: string
  action: string
  reason: string
  generation: string
  protocol_version: string
}
export type AuditPage = { rows: AuditRow[]; has_more: boolean }
export type AuditCursor = { before: number; cursor: string }
export type Job = { id: string; cron: string; timezone: string; enabled: number; next_at: number; revision: number }
export type JobRun = {
  id: string
  job_id: string
  trigger_type: string
  scheduled_at: number
  started_at: number
  finished_at: number
  status: string
  result_text: string
}

export function reportPath(query: ReportQuery, csv = false) {
  const params = new URLSearchParams({
    period: query.period,
    dimension: query.dimension,
    source: query.source,
    from: String(query.from),
    until: String(query.until),
  })
  if (query.owner) params.set('owner', query.owner)
  if (query.device) params.set('device', query.device)
  return '/history/traffic' + (csv ? '.csv?' : '?') + params
}

export async function exportReport(query: ReportQuery) {
  const response = await fetch('/api/v1' + reportPath(query, true), { signal: AbortSignal.timeout(12000) })
  if (!response.ok) {
    const error = await response.json().catch(() => null) as { error?: string } | null
    throw new ApiError(response.status, error?.error ?? '下载失败，请重试')
  }
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement('a')
  link.href = url
  link.download = query.source === 'direct' ? 'direct-traffic-history.csv' : 'traffic-history.csv'
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function auditPage(category: AuditCategory, cursor?: AuditCursor) {
  const params = new URLSearchParams({ category })
  if (cursor) {
    params.set('before', String(cursor.before))
    params.set('cursor', cursor.cursor)
  }
  return api<AuditPage>('/history/audit?' + params)
}

export function dateTime(value: number, timeZone = 'Asia/Shanghai') {
  if (!value) return '—'
  return new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'medium', timeZone }).format(value)
}

const jobNames: Record<string, string> = {
  collect: '归集历史流量',
  retention: '清理过期历史',
}

export const jobName = (id: string) => jobNames[id] ?? id
