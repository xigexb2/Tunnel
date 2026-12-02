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
  include_api_access: false,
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
