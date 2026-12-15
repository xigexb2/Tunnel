import { api } from '../../api'
import type { HealthCheck } from '../health/check'
import type { PublicHealth } from '../public-api'

export type RouteKind = 'ws' | 'wss'
export type RouteIngressInput = {
  label: string
  host: string
  kind: RouteKind
  port: number
}
export type RouteIngress = RouteIngressInput & { id: string; revision: string | number }
export type RouteTarget = { provider: string; target: string; protocol: 'tcp' | 'udp' }
export type RoutePathInput = {
  label: string; path: string; enabled: boolean; targets: RouteTarget[]; health_check?: HealthCheck | null
}
export type RoutePath = Omit<RoutePathInput, 'targets'> & {
  id: string; revision: string | number; listening: boolean; health: PublicHealth
  targets: (RouteTarget & { health: PublicHealth; online: boolean })[]
}

const routes = '/route-ingresses'
const routePath = (id: string) => routes + '/' + encodeURIComponent(id)
const paths = (id: string) => routePath(id) + '/paths'
const pathRow = (routeId: string, pathId: string) => paths(routeId) + '/' + encodeURIComponent(pathId)
const expected = (current: { revision: string | number }) => '?' + new URLSearchParams({ revision: String(current.revision) })

export const routeIngressPorts = (signal?: AbortSignal) =>
  api<Record<RouteKind, number[]>>(routes + '/ports', 'GET', undefined, signal)
export const routeIngresses = (signal?: AbortSignal) => api<RouteIngress[]>(routes, 'GET', undefined, signal)
export const routePaths = (routeId: string, signal?: AbortSignal) => api<RoutePath[]>(paths(routeId), 'GET', undefined, signal)
export const saveRouteIngress = (data: RouteIngressInput, row?: RouteIngress) => row
  ? api<RouteIngress>(routePath(row.id), 'PUT', { ...data, revision: row.revision })
  : api<RouteIngress>(routes, 'POST', data)
export const removeRouteIngress = (row: RouteIngress) => api(routePath(row.id) + expected(row), 'DELETE')
export const saveRoutePath = (routeId: string, data: RoutePathInput, row?: RoutePath) => row
  ? api<RoutePath>(pathRow(routeId, row.id), 'PUT', { ...data, revision: row.revision })
  : api<RoutePath>(paths(routeId), 'POST', data)
export const removeRoutePath = (routeId: string, row: RoutePath) => api(pathRow(routeId, row.id) + expected(row), 'DELETE')
export function routeEndpoint(row: RouteIngress) {
  const defaultPort = row.kind === 'ws' ? 80 : 443
  return row.kind + '://' + row.host + (row.port === defaultPort ? '' : ':' + row.port)
}
