import { api } from '../api'

export type PublicKind = 'http' | 'https' | 'tcpmux'
export type PublicDomain = { host: string; owner: string }
export type PublicRouteConfig = {
  label: string
  host: string
  kind: PublicKind
  provider: string
  target: string
  enabled: boolean
  path?: string
  username?: string | null
  route_user?: string | null
  rewrite_host?: string | null
  request_headers?: Record<string, string>
  response_headers?: Record<string, string>
  force_https?: boolean
  connect_passthrough?: boolean
}
export type PublicRoute = {
  id: string
  owner: string
  revision: number
  config: PublicRouteConfig
  requires_password: boolean
}
export type PublicRouteInfo = {
  route: PublicRoute
  listening: boolean
  security_group_id: string | null
  metrics: { active: number; established: string; failed: string; upload: string; download: string }
}
export type PublicEndpoints = Record<PublicKind | 'https_terminate', string | null>
export type PublicSnapshot = { routes: PublicRouteInfo[]; endpoints: PublicEndpoints }

export const getPublicDomains = () => api<PublicDomain[]>('/public-domains')
export const getPublicRoutes = () => api<PublicSnapshot>('/public-routes')
export const savePublicDomain = (host: string, owner: string) => api<PublicDomain>('/public-domains', 'POST', { host, owner })
export const removePublicDomain = (host: string) => api('/public-domains/' + encodeURIComponent(host), 'DELETE')

export function savePublicRoute(config: PublicRouteConfig, password?: string, current?: PublicRoute) {
  const data = { config, password, revision: current?.revision }
  return current
    ? api<PublicRoute>('/public-routes/' + current.id, 'PUT', data)
    : api<PublicRoute>('/public-routes', 'POST', data)
}

export const removePublicRoute = (id: string) => api('/public-routes/' + id, 'DELETE')
export const bindPublicGroup = (id: string, group_id: string | null) => (
  api('/public-routes/' + id + '/security-group', 'PUT', { group_id })
)
