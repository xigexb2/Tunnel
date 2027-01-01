import { api } from '../../api'

export type ConfigurationKind = 'mapping' | 'visitor' | 'device_runtime' | 'native_group' | 'public_route' | 'endpoint'
export type ConfigurationPhase = 'persisted' | 'dispatched' | 'prepared' | 'committed' | 'applied'
  | 'platform_applied' | 'failed' | 'superseded'

export type ConfigurationFilters = {
  keyword?: string
  keyword_codes?: string
  kind?: ConfigurationKind
  resource?: string
  endpoint?: string
  device?: string
  operation_id?: string
  phase?: ConfigurationPhase
}

export type ConfigurationEvent = {
  operation_id: string
  owner: string
  kind: string
  resource: string
  resource_name?: string | null
  device: string | null
  device_name?: string | null
  action: string
  revision: string | number
  phase: string
  session: string | null
  result: string | null
  at: number
}

export type ConfigurationPage = { items: ConfigurationEvent[]; total: number; page: number; page_size: number }

async function requestPage(filters: ConfigurationFilters, page: number, size: number, signal: AbortSignal) {
  const query = new URLSearchParams({ page: String(page), page_size: String(size) })
  for (const [key, value] of Object.entries(filters)) {
    if (value?.trim()) query.set(key, value.trim())
  }
  return api<ConfigurationPage>('/history/configuration?' + query, 'GET', undefined, signal)
}

export async function loadConfigurationHistory(filters: ConfigurationFilters, page: number, size: number, signal: AbortSignal) {
  const response = await requestPage(filters, page, size, signal)
  const last = Math.max(1, Math.ceil(response.total / size))
  return page > last ? requestPage(filters, last, size, signal) : response
}
