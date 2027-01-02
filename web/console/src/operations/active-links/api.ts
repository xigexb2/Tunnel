/** 活动业务链路查询、限速和断开的管理接口。 */

import { api } from '../../api'
import type { DirectionRates } from '../bandwidth-fields'

export type ActiveLink = {
  id: string
  path: string
  kind: string
  transport: string | null
  peer: string | null
  provider: string | null
  visitor: string | null
  started_at_ms: number
  last_activity_at_ms: number
  bytes_up: number | string
  bytes_down: number | string
  bandwidth: DirectionRates
  closing: boolean
  can_limit?: boolean
  public_route?: boolean
  endpoint_id?: string | null
  endpoint_path?: string | null
  route_mode?: 'endpoint_direct' | 'server_relay' | null
}

export type ActiveLinkFilters = { page: number; page_size: number; keyword?: string; kind?: string; path?: string; endpoint_id?: string; route_mode?: 'endpoint_direct' | 'server_relay'; client?: string; provider?: string; visitor?: string }
export type ActiveLinkPage = { items: ActiveLink[]; total: number; page: number; page_size: number; sampled_at: number }

const resource = '/active-links'
const linkPath = (id: string) => resource + '/' + encodeURIComponent(id)

export function listActiveLinks(filters: ActiveLinkFilters, signal: AbortSignal) {
  const query = new URLSearchParams({ page: String(filters.page), page_size: String(filters.page_size) })
  if (filters.keyword) query.set('keyword', filters.keyword)
  if (filters.kind) query.set('kind', filters.kind)
  if (filters.path) query.set('path', filters.path)
  if (filters.endpoint_id) query.set('endpoint_id', filters.endpoint_id)
  if (filters.route_mode) query.set('route_mode', filters.route_mode)
  if (filters.client) query.set('client', filters.client)
  if (filters.provider) query.set('provider', filters.provider)
  if (filters.visitor) query.set('visitor', filters.visitor)
  return api<ActiveLinkPage>(resource + '?' + query, 'GET', undefined, signal)
}

export const getActiveLink = (id: string, signal: AbortSignal) =>
  api<ActiveLink>(linkPath(id), 'GET', undefined, signal)

export const limitActiveLink = (id: string, rates: DirectionRates, signal: AbortSignal) =>
  api<ActiveLink>(linkPath(id) + '/bandwidth', 'PUT', rates, signal)

export const closeActiveLink = (id: string, signal: AbortSignal) =>
  api<{ closed: boolean }>(linkPath(id), 'DELETE', undefined, signal)
