import { api, type MappingRelay, type RelayProtocol } from '../api'
import { securityBindingInput, type SecurityGroup } from './api'

export const publicRoutePathPrefix = '/_xigexb/public/'
export type PublicKind = 'http' | 'https' | 'tcpmux'
export type PublicHealthCheck = {
  kind: 'tcp' | 'http'
  interval_seconds: number
  timeout_seconds: number
  failure_threshold: number
  path?: string
  headers?: Record<string, string>
}
export type PublicHealth = {
  status: 'disabled' | 'paused' | 'waiting_for_listener' | 'pending' | 'healthy' | 'degraded' | 'unhealthy'
  checked_at_ms: number | null
  consecutive_failures: number
  reason: 'timeout' | 'backend_connection_failed' | 'invalid_http_response' | 'unexpected_http_status' | null
  http_status: number | null
}
export type PublicDomain = { host: string; owner: string }
export type PublicBackend = { provider: string; target: string }
export type PublicMember = PublicBackend & { online: boolean; health: PublicHealth }
export type PublicRouteConfig = {
  label: string
  host: string
  kind: PublicKind
  provider: string
  target: string
  backends?: PublicBackend[]
  enabled: boolean
  path?: string
  username?: string | null
  route_user?: string | null
  rewrite_host?: string | null
  request_headers?: Record<string, string>
  response_headers?: Record<string, string>
  force_https?: boolean
  connect_passthrough?: boolean
  proxy_protocol?: 'v1' | 'v2' | null
  relay_protocol?: RelayProtocol | null
  relay_compression?: boolean | null
  health_check?: PublicHealthCheck | null
}
export type PublicRoute = {
  id: string
  owner: string
  revision: number
  config: PublicRouteConfig
  requires_password: boolean
}
export type PublicRouteInfo = Omit<MappingRelay, 'relay_protocol' | 'relay_compression'> & {
  route: PublicRoute
  listening: boolean
  security_group_id: string | null
  health: PublicHealth
  members?: PublicMember[]
  metrics: { active: number; established: string; failed: string; upload: string; download: string }
}
export type PublicEndpoints = Record<PublicKind | 'https_terminate' | 'https_http3', string | null>
export type PublicSnapshot = {
  routes: PublicRouteInfo[]
  endpoints: PublicEndpoints
  bound_endpoints?: PublicEndpoints
  listener_mode?: 'on_demand' | 'always_on'
}

export const getPublicDomains = () => api<PublicDomain[]>('/public-domains')
export const getPublicRoutes = (signal?: AbortSignal) => api<PublicSnapshot>('/public-routes', 'GET', undefined, signal)
export const savePublicDomain = (host: string, owner: string) => api<PublicDomain>('/public-domains', 'POST', { host, owner })
export const removePublicDomain = (host: string) => api('/public-domains/' + encodeURIComponent(host), 'DELETE')

export function savePublicRoute(config: PublicRouteConfig, password?: string, current?: PublicRoute) {
  const data = { config, password, revision: current?.revision }
  return current
    ? api<PublicRoute>('/public-routes/' + current.id, 'PUT', data)
    : api<PublicRoute>('/public-routes', 'POST', data)
}

export const removePublicRoute = (id: string) => api('/public-routes/' + id, 'DELETE')
export const bindPublicGroup = (id: string, group?: SecurityGroup, previousGroup?: SecurityGroup) => (
  api('/public-routes/' + id + '/security-group', 'PUT', securityBindingInput(group, previousGroup))
)
