import { api } from '../../api'
import { credentialApi } from '../../accounts/credential-api'

export const proxyProtocols = [
  { value: 'http', label: 'HTTP' },
  { value: 'https', label: 'HTTPS' },
  { value: 'socks5', label: 'SOCKS5' },
  { value: 'socks5h', label: 'SOCKS5H（远程 DNS）' },
] as const

export type ProxyProtocol = typeof proxyProtocols[number]['value']
export type ProxyStatus = 'unknown' | 'available' | 'unavailable' | 'disabled' | 'expired'

export const statusView: Record<ProxyStatus, { label: string; color: string }> = {
  unknown: { label: '未测试', color: 'default' },
  available: { label: '正常', color: 'green' },
  unavailable: { label: '连接失败', color: 'red' },
  disabled: { label: '已停用', color: 'default' },
  expired: { label: '已过期', color: 'orange' },
}

export type ProxyCheck = { name: string; ok: boolean; latency_ms?: number | null; message: string }
const qualityLabels = { excellent: '优', good: '良', fair: '一般', poor: '较差', unavailable: '不可用' }
type ProxyQuality = keyof typeof qualityLabels
type ProxyNetwork = { exit_ip?: string | null; country_code?: string | null; quality?: ProxyQuality | null }
export type ProxyReport = ProxyNetwork & { tested_at: number; checks: ProxyCheck[] }
const regions = new Intl.DisplayNames(['zh-CN'], { type: 'region' })

export function proxyCountry(code?: string | null) {
  return code ? regions.of(code) ?? code : '—'
}

export function proxyQuality(quality?: ProxyQuality | null) {
  return quality ? qualityLabels[quality] : '—'
}

export type ProxyInput = {
  name: string
  protocol: ProxyProtocol
  host: string
  port: number
  username?: string | null
  password?: string | null
  enabled: boolean
  fallback_id?: string | null
  expires_at?: number | null
}

export type DownloadProxy = Omit<ProxyInput, 'password'> & ProxyNetwork & {
  id: string
  has_password: boolean
  created_at: number
  updated_at: number
  tested_at?: number | null
  latency_ms?: number | null
  status: ProxyStatus
  report?: ProxyReport | null
}

export type ProxyPage = { items: DownloadProxy[]; total: number; page: number; page_size: number }
export type ProxySort = 'name' | 'protocol' | 'latency_ms' | 'expires_at' | 'created_at' | 'status'
export type ProxyQuery = { keyword?: string; protocol?: ProxyProtocol; status?: ProxyStatus; sort?: ProxySort; order?: 'asc' | 'desc' }
const path = '/download-proxies'

export function listProxies(page: number, pageSize: number, filters: ProxyQuery, signal?: AbortSignal) {
  const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) })
  for (const [name, value] of Object.entries(filters)) {
    if (value) params.set(name, value)
  }
  return api<ProxyPage>(path + '?' + params, 'GET', undefined, signal)
}

export async function proxyOptions(signal?: AbortSignal) {
  const rows: DownloadProxy[] = []
  for (let page = 1; ; page++) {
    const result = await listProxies(page, 100, {}, signal)
    rows.push(...result.items)
    if (!result.items.length || rows.length >= result.total || result.page < page) break
  }
  return rows
}

export function saveProxy(id: string | undefined, config: ProxyInput, signal?: AbortSignal) {
  return credentialApi<DownloadProxy>(id ? path + '/' + encodeURIComponent(id) : path, id ? 'PUT' : 'POST', config, signal)
}

export function removeProxy(id: string, signal?: AbortSignal) {
  return api(path + '/' + encodeURIComponent(id), 'DELETE', undefined, signal)
}

export function checkProxy(id: string, action: 'test' | 'quality', signal?: AbortSignal) {
  return api<DownloadProxy>(path + '/' + encodeURIComponent(id) + '/' + action, 'POST', undefined, signal)
}

export const maxProxyQuickImport = 20
export const maxProxyFileImport = 256
export type ProxyImportItem = ProxyInput & { id?: string }
export type ProxyImport = { items: ProxyImportItem[] } | { urls: string[] }
export function importProxies(payload: ProxyImport, signal?: AbortSignal) {
  return credentialApi<{ count: number }>(path + '/import', 'POST', payload, signal)
}

export function exportProxies(signal?: AbortSignal) {
  return api<{ items: ProxyImportItem[] }>(path + '/export', 'GET', undefined, signal)
}

export function proxyAddress(proxy: Pick<DownloadProxy, 'host' | 'port'>) {
  const host = proxy.host.includes(':') && !proxy.host.startsWith('[') ? '[' + proxy.host + ']' : proxy.host
  return host + ':' + proxy.port
}
