import { api, type Client } from '../../api'
import type { PublicRouteInfo } from '../../ingress/public-api'

export type WafMode = 'Detect' | 'Block'
export type WafScope =
  | { kind: 'global' }
  | { kind: 'management' }
  | { kind: 'client'; target: string }
  | { kind: 'mapping'; target: string }
export type WafRule = { id: string; name: string; enabled: boolean; seclang: string }
export type WafBinding = { rule_id: string; scope: WafScope; enabled: boolean }
export type WafCatalog = {
  enabled: boolean
  management_enabled: boolean
  mode: WafMode
  limits: { max_header_bytes: number; max_body_bytes: number; request_timeout_ms: number }
  rules: WafRule[]
  bindings: WafBinding[]
  clients: Record<string, boolean>
  /** 仅旧版策略迁移使用，规则库页面会原样保留。 */
  legacy_route_fallback?: boolean
}

export const getWafCatalog = (signal?: AbortSignal) => api<WafCatalog>('/waf/catalog', 'GET', undefined, signal)
export const updateWafCatalog = (catalog: WafCatalog, signal?: AbortSignal) =>
  api<WafCatalog>('/waf/catalog', 'PUT', catalog, signal)
export const getWafClients = (signal?: AbortSignal) => api<Client[]>('/clients/options', 'GET', undefined, signal)
export const getWafRoutes = (signal?: AbortSignal) => api<import('../../ingress/public-api').PublicSnapshot>('/public-routes', 'GET', undefined, signal)

export function scopeKey(scope: WafScope) {
  return scope.kind === 'global' || scope.kind === 'management' ? scope.kind : `${scope.kind}:${scope.target}`
}

export function scopeLabel(scope: WafScope, clients: Client[], routes: PublicRouteInfo[]) {
  if (scope.kind === 'global') return '全局规则'
  if (scope.kind === 'management') return '系统管理 Web'
  if (scope.kind === 'client') return `客户端：${clients.find(client => client.id === scope.target)?.label ?? scope.target}`
  const route = routes.find(item => item.route.id === scope.target)?.route
  return `穿透业务：${route?.config.label ?? scope.target}`
}
