import { api, ApiError, consoleSessionSignal, readApiError } from '../api'
import { formatDateTime } from '../display/date-time'

export type Period = 'minute' | 'hour' | 'day' | 'month'
export type ReportQuery = {
  period: Period
  dimension: 'global' | 'account' | 'endpoint' | 'device' | 'credential' | 'mapping' | 'node'
  source: 'relay' | 'direct'
  order: 'newest' | 'oldest'
  from: number
  until: number
  owner?: string
  device?: string
  resource?: string
  keyword?: string
}
export type ReportRow = {
  owner: string
  device: string
  resource?: string | null
  bucket: number
  bytes_up: string | null
  bytes_down: string | null
  datagrams_up: string
  datagrams_down: string
  unsettled?: string | null
  reporting?: 'gateway_observed' | 'endpoint_reported' | 'endpoint_unsettled' | 'endpoint_unreported'
  provider_matched?: string | null
  provider_mismatched?: string | null
}
export type TrafficCollection = {
  observed_at: number
  last_completed_at: number | null
  scan_age_ms: number | null
  pending_batch_age_ms: number | null
}
export type Report = {
  timezone: string
  has_more: boolean
  next_cursor: string | null
  collection?: TrafficCollection | null
  totals: TrafficTotals
  rows: ReportRow[]
}
export type TrafficTotals = {
  bytes_up: string
  bytes_down: string
  datagrams_up: string
  datagrams_down: string
  unsettled?: string | null
}
export type AuditCategory = 'login' | 'connection' | 'operation' | 'notification'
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
export function jobRunElapsed(row: JobRun): number | null {
  return row.finished_at > 0 && row.finished_at >= row.started_at ? row.finished_at - row.started_at : null
}

export type JobRunPage = { items: JobRun[]; total: number; page: number; page_size: number }
export type JobRunFilters = {
  job_id?: string
  trigger_type?: string
  status?: string
  keyword?: string
  keyword_codes?: string
}

export function loadJobRuns(filters: JobRunFilters, page: number, size: number, signal: AbortSignal) {
  const query = new URLSearchParams({ page: String(page), page_size: String(size) })
  for (const [key, value] of Object.entries(filters)) {
    if (value?.trim()) query.set(key, value.trim())
  }
  return api<JobRunPage>('/jobs/runs?' + query, 'GET', undefined, signal)
}

function reportParams(query: ReportQuery) {
  const params = new URLSearchParams({
    period: query.period,
    dimension: query.dimension,
    source: query.source,
    order: query.order,
    from: String(query.from),
    until: String(query.until),
  })
  if (query.owner) params.set('owner', query.owner)
  if (query.device) params.set('device', query.device)
  if (query.resource) params.set('resource', query.resource)
  if (query.keyword) params.set('keyword', query.keyword)
  return params
}

export function loadReport(query: ReportQuery, limit: number, cursor: string | undefined, signal: AbortSignal) {
  const params = reportParams(query)
  params.set('limit', String(limit))
  if (cursor) params.set('cursor', cursor)
  return api<Report>('/history/traffic?' + params, 'GET', undefined, signal)
}

export async function exportReport(query: ReportQuery, signal: AbortSignal) {
  const session = consoleSessionSignal()
  const request = AbortSignal.any([signal, session, AbortSignal.timeout(240_000)])
  const path = '/history/traffic/exports'
  type ExportReceipt = { id: string; status: 'pending' | 'ready' | 'failed'; error: string | null }
  let receipt = await api<ExportReceipt>(path, 'POST', query, request)
  const task = path + '/' + encodeURIComponent(receipt.id)
  try {
    while (receipt.status === 'pending') {
      await waitForExport(request)
      receipt = await api<ExportReceipt>(task, 'GET', undefined, request)
    }
    if (receipt.status === 'failed') {
      if (receipt.error === 'CSV 超过 16 MiB，请缩小筛选范围') throw new ApiError(413, receipt.error)
      throw new ApiError(503, '暂时无法导出流量报表，请重试')
    }
    const response = await fetch('/api/v1' + task + '/download', {
      mode: 'same-origin',
      signal: request,
    })
    if (!response.ok) throw await readApiError(response, '下载失败，请重试')
    const contents = await response.blob()
    request.throwIfAborted()
    const url = URL.createObjectURL(contents)
    const link = document.createElement('a')
    link.href = url
    link.download = query.source === 'direct' ? 'direct-traffic-history.csv' : 'traffic-history.csv'
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  } finally {
    if (!session.aborted) void api<void>(task, 'DELETE').catch(() => {})
  }
}

function waitForExport(signal: AbortSignal) {
  signal.throwIfAborted()
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', abort)
      resolve()
    }, 750)
    function abort() {
      clearTimeout(timer)
      reject(signal.reason)
    }
    signal.addEventListener('abort', abort, { once: true })
  })
}

export function auditPage(
  category: AuditCategory, pageSize: number, keyword: string, codes: readonly string[], endpoint?: string,
  cursor?: AuditCursor, signal?: AbortSignal,
) {
  const params = new URLSearchParams({ category, page_size: String(pageSize) })
  if (keyword) params.set('keyword', keyword)
  if (codes.length) params.set('keyword_codes', codes.join(','))
  if (endpoint) params.set('endpoint', endpoint)
  if (cursor) {
    params.set('before', String(cursor.before))
    params.set('cursor', cursor.cursor)
  }
  return api<AuditPage>('/history/audit?' + params, 'GET', undefined, signal)
}

export function dateTime(value: number, timeZone = 'Asia/Shanghai') {
  if (!value) return '—'
  return formatDateTime(value, 'milliseconds', timeZone)
}

export const jobNames: Record<string, string> = {
  collect: '归集历史流量',
  retention: '清理过期历史',
}

export const jobRunStatuses: Record<string, string> = {
  running: '运行中', success: '已完成', failed: '失败', interrupted: '已中断', abandoned: '已中断',
}
export const jobRunTriggers: Record<string, string> = { manual: '手动', scheduled: '定时' }
export const jobName = (id: string) => jobLabel(jobNames, id, '未知任务')
export const jobRunStatus = (status: string) => jobLabel(jobRunStatuses, status, '未知状态')
export const jobRunTrigger = (trigger: string) => jobLabel(jobRunTriggers, trigger, '未知触发方式')

function jobLabel(labels: Record<string, string>, value: string, fallback: string) {
  return Object.hasOwn(labels, value) ? labels[value] : fallback
}
