import { api } from '../api'

export type LogLevel = 'debug' | 'info' | 'warn' | 'error'
export type LogSettings = {
  level: LogLevel
  sample_initial: number
  sample_every: number
  retention_hours: number
  include_api_access: boolean
}
export const defaultLogSettings: LogSettings = {
  level: 'info',
  sample_initial: 100,
  sample_every: 1,
  retention_hours: 720,
  include_api_access: true,
}
export type SystemLogFilter = {
  from?: number
  to?: number
  level?: LogLevel
  component?: string
  keyword?: string
}
export type SystemLogRow = {
  id: number
  occurred_at: number
  level: LogLevel
  component: string
  message: string
}
type SystemLogPage = {
  items: SystemLogRow[]
  total: number
  page: number
  page_size: number
  stats: { capacity: number; stored: number; written: number; dropped: number }
  settings: LogSettings
}
export const logLevels = [
  { value: 'debug', label: '调试' },
  { value: 'info', label: '信息' },
  { value: 'warn', label: '警告' },
  { value: 'error', label: '错误' },
]
export const logComponents = new Map([
  ['admin.api', '管理请求'], ['acme', '证书签发'], ['client', '客户端'],
  ['server', '服务端'], ['gateway', '网关'], ['management', '管理接口'], ['storage', '数据存储'],
  ['notifications', '通知'], ['session', '会话'], ['logging', '日志'],
])

export const initialFilters = () => ({
  range: 3600, from: '', to: '', level: undefined as LogLevel | undefined, component: '', keyword: '',
})

/** 相对时间只在重新查询时计算，翻页和清理共用上次成功读取的时间范围。 */
export function resolveLogFilter(selected: ReturnType<typeof initialFilters>): SystemLogFilter {
  const now = Math.floor(Date.now() / 1000)
  const custom = selected.range === 0
  const from = custom ? (selected.from ? Math.floor(Date.parse(selected.from) / 1000) : undefined) : now - selected.range
  const to = custom && selected.to ? Math.floor(Date.parse(selected.to) / 1000) : now
  if (custom) {
    if (from === undefined && !selected.to) throw new Error('请至少选择开始时间或结束时间。')
    if (!Number.isFinite(to) || to < 0) throw new Error('请重新选择有效的结束时间。')
    if (from !== undefined && (!Number.isFinite(from) || from < 0)) throw new Error('请重新选择有效的开始时间。')
    if (from !== undefined && from > to) throw new Error('开始时间须早于或等于结束时间。')
  }
  const component = selected.component?.trim() ?? ''
  const componentCode = [...logComponents].find(([, label]) => label === component)?.[0] ?? component
  const keyword = selected.keyword?.trim() ?? ''
  const bytes = new TextEncoder()
  if (bytes.encode(componentCode).length > 64) throw new Error('组件筛选最多 64 字节，请缩短组件名称。')
  if (bytes.encode(keyword).length > 160) throw new Error('搜索关键词最多 160 字节，请缩短关键词。')
  return { from, to, level: selected.level, component: componentCode || undefined, keyword: keyword || undefined }
}
const path = '/system-logs'

function query(filter: SystemLogFilter & { page?: number; page_size?: number }) {
  const params = new URLSearchParams()
  for (const [name, value] of Object.entries(filter)) {
    if (value !== undefined && value !== '') params.set(name, String(value))
  }
  return params.toString()
}
export const getSystemLogs = (filter: SystemLogFilter, page: number, pageSize: number, signal: AbortSignal) =>
  api<SystemLogPage>(path + '?' + query({ ...filter, page, page_size: pageSize }), 'GET', undefined, signal)
export const saveLogSettings = (settings: LogSettings, signal: AbortSignal) =>
  api<LogSettings>(path + '/settings', 'PUT', settings, signal)
export const clearSystemLogs = (filter: SystemLogFilter, signal: AbortSignal) =>
  api<{ deleted: number }>(path + '?' + query(filter), 'DELETE', undefined, signal)
