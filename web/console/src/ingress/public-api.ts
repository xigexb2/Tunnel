import { api, type MappingRelay, type RelayProtocol } from '../api'
import type { HealthCheck } from './health/check'
import type { HttpHeaderRule } from '../generated/openapi'
import type { SecurityBindingSpec } from './api'

export const publicRoutePathPrefix = '/_xigexb/public/'
export type PublicKind = 'http' | 'https' | 'tcpmux'
export type EndpointProtocol = 'tcp' | 'tls' | 'udp' | 'quic'
export const endpointProtocols = [
  { value: 'tcp', label: 'TCP' },
  { value: 'tls', label: 'TLS（端点卸载）' },
  { value: 'udp', label: 'UDP' },
  { value: 'quic', label: 'QUIC' },
] satisfies { value: EndpointProtocol; label: string }[]
export const publicRouteKinds = [
  { value: 'http', label: 'Web 反向代理' },
  { value: 'https', label: 'HTTPS 透传（目标处理 TLS）' },
  { value: 'tcpmux', label: 'TCPMUX' },
] satisfies { value: PublicKind; label: string }[]
export type PublicHealthCheck = HealthCheck
export type PublicHealth = {
  status: 'disabled' | 'paused' | 'waiting_for_listener' | 'pending' | 'healthy' | 'degraded' | 'unhealthy'
  checked_at_ms: number | null
  consecutive_failures: number
  latency_ms?: number | null
  consecutive_successes?: number
  reason: 'timeout' | 'backend_connection_failed' | 'invalid_http_response' | 'unexpected_http_status'
    | 'tls_handshake_failed' | 'invalid_websocket_upgrade' | 'udp_response_mismatch'
    | 'response_too_slow' | 'body_mismatch' | 'body_forbidden' | 'body_too_large'
    | 'invalid_http_body' | 'unsupported_content_encoding' | 'recovering' | null
  http_status: number | null
}
export type PublicDomainCertificate = { fingerprint: string; expires_at: number; uploaded_at: number; resource_id: string }
export type DomainDeleteBlocker = { host: string; kind: string; resource: string }
export type PublicDomainDeleteResult = {
  deleted: number
  blocked: Array<{ host: string; reason?: string; blockers?: DomainDeleteBlocker[] }>
}
export type PublicDomain = {
  host: string
  owner: string
  certificate_id?: string | null
  certificate_name?: string | null
  certificate?: PublicDomainCertificate | null
}
export type PublicBackend = { provider: string; target: string }
export type PublicMember = PublicBackend & { online: boolean; health: PublicHealth }
export type WebProxy = {
  connect_timeout_ms?: number
  read_timeout_ms?: number
  send_timeout_ms?: number
  client_max_body_size?: number
  hide_headers?: string[]
  clear_request_headers?: string[]
  host_mode?: 'original' | 'domain' | 'proxy'
  ssl_name?: string
  redirect?: { from: string; to: string }
}
export type PublicRouteConfig = {
  label: string
  host: string
  kind: PublicKind
  provider: string
  target: string
  backends?: PublicBackend[]
  enabled: boolean
  /** 仅终止 HTTP 业务使用，null 表示继承客户端 WAF 开关。 */
  waf_enabled?: boolean | null
  path?: string
  listen_port: number
  /** 空值表示服务端入口，填写后使用指定 Endpoint 的端口池。 */
  ingress_endpoints?: string[]
  /** 仅用于端点承载的独立传输层入口。 */
  endpoint_protocol?: EndpointProtocol
  web_tls?: boolean
  web_http3?: boolean
  web_proxy?: WebProxy | null
  force_https?: boolean
  username?: string | null
  route_user?: string | null
  request_header_rules?: HttpHeaderRule[]
  response_header_rules?: HttpHeaderRule[]
  connect_passthrough?: boolean
  proxy_protocol?: 'v2' | null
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
export type PublicRoutePort = { port: number; http: boolean; https: boolean; http3: boolean; tcpmux: boolean; udp: boolean }
export type PublicSnapshot = {
  routes: PublicRouteInfo[]
  listener_mode: 'on_demand'
}

export const getPublicDomains = (signal?: AbortSignal) => api<PublicDomain[]>('/public-domains', 'GET', undefined, signal)
export const getPublicRoutes = (signal?: AbortSignal) => api<PublicSnapshot>('/public-routes', 'GET', undefined, signal)
export const getPublicRoutePorts = (signal?: AbortSignal, query = '') => api<PublicRoutePort[]>(`/public-routes/ports${query}`, 'GET', undefined, signal)
export const savePublicDomain = (host: string, owner: string, certificate_id?: string | null, signal?: AbortSignal) =>
  api<PublicDomain>('/public-domains', 'POST', { host, owner, certificate_id }, signal)
const domainPath = (host: string) => '/public-domains/' + encodeURIComponent(host)
export const removePublicDomain = (host: string) => api(domainPath(host), 'DELETE')
export const updatePublicDomain = (
  previousHost: string, host: string, owner: string, certificate_id?: string | null, signal?: AbortSignal,
) => api<PublicDomain>(domainPath(previousHost), 'PUT', { host, owner, certificate_id }, signal)
export const removePublicDomains = (hosts: string[], signal?: AbortSignal) =>
  api<PublicDomainDeleteResult>('/public-domains/delete', 'POST', { hosts }, signal)
export const removeDomainCertificate = (host: string) =>
  api<{ deleted: boolean }>(domainPath(host) + '/certificate', 'DELETE')

export function savePublicRoute(config: PublicRouteConfig, password?: string, current?: PublicRoute) {
  const data = { config, password, revision: current?.revision }
  return current
    ? api<PublicRoute>('/public-routes/' + current.id, 'PUT', data)
    : api<PublicRoute>('/public-routes', 'POST', data)
}

export const removePublicRoute = (id: string) => api('/public-routes/' + id, 'DELETE')
export const bindPublicGroups = (id: string, bindings: SecurityBindingSpec[], signal?: AbortSignal) =>
  api('/public-routes/' + encodeURIComponent(id) + '/security-group', 'PUT', { bindings }, signal)
