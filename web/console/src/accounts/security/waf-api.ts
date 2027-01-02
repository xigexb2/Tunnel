import { api, type Client } from '../../api'

export type WafMode = 'Detect' | 'Block'
export type WafScope =
  | { kind: 'global' }
  | { kind: 'management' }
  | { kind: 'client'; target: string }
  | { kind: 'endpoint'; target: string }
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
  endpoints: Record<string, boolean>
  /** 仅旧版策略迁移使用，规则库页面会原样保留。 */
  legacy_route_fallback?: boolean
}
export type WafRouteOption = {
  id: string
  owner: string
  label: string
  host: string
  kind: string
  provider: string
  enabled: boolean
  waf_enabled?: boolean | null
}
export type WafEndpointOption = { id: string; name: string; address: string; enabled: boolean; status?: string }

export const getWafCatalog = (signal?: AbortSignal) => api<WafCatalog>('/waf/catalog', 'GET', undefined, signal)
export const updateWafCatalog = (catalog: WafCatalog, signal?: AbortSignal) =>
  api<WafCatalog>('/waf/catalog', 'PUT', catalog, signal)
/** WAF 属于系统安全配置，读取管理员可关联的全量客户端而非当前账号选项。 */
export const getWafClients = (signal?: AbortSignal) => api<{ clients: Client[]; truncated: boolean }>('/waf/clients', 'GET', undefined, signal)
export const getWafRoutes = (signal?: AbortSignal) => api<import('../../ingress/public-api').PublicSnapshot>('/public-routes', 'GET', undefined, signal)
/** 路由选项有界返回，截断时由管理台显示告警，避免静默丢失关联目标。 */
export const getWafRouteOptions = (signal?: AbortSignal) => api<{ routes: WafRouteOption[]; truncated: boolean }>('/waf/routes', 'GET', undefined, signal)
export const getWafEndpointOptions = (signal?: AbortSignal) => api<{ endpoints: WafEndpointOption[] }>('/waf/endpoints', 'GET', undefined, signal)
export const getEndpointWaf = (id: string, signal?: AbortSignal) =>
  api<{ enabled: boolean }>(`/waf/endpoints/${encodeURIComponent(id)}`, 'GET', undefined, signal)
export const updateEndpointWaf = (id: string, enabled: boolean, expectedEnabled: boolean, signal?: AbortSignal) =>
  api<{ enabled: boolean }>(`/waf/endpoints/${encodeURIComponent(id)}`, 'PUT', {
    enabled,
    expected_enabled: expectedEnabled,
  }, signal)

export function scopeKey(scope: WafScope) {
  return scope.kind === 'global' || scope.kind === 'management' ? scope.kind : `${scope.kind}:${scope.target}`
}

export function scopeLabel(scope: WafScope, clients: Client[], routes: WafRouteOption[]) {
  if (scope.kind === 'global') return '全局规则'
  if (scope.kind === 'management') return '系统管理 Web'
  if (scope.kind === 'client') return `客户端：${clients.find(client => client.id === scope.target)?.label ?? scope.target}`
  if (scope.kind === 'endpoint') return `Endpoint：${scope.target}`
  const route = routes.find(item => item.id === scope.target)
  return `穿透业务：${route?.label ?? scope.target}`
}
