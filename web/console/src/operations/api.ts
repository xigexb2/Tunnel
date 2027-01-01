import { api } from '../api'

export type XtcpRetry = {
  direct_timeout_ms: number
  min_retry_interval_seconds: number
  max_retries_per_hour: number
}

export type VisitorAccess = {
  device: string
  enabled: boolean
  listen: string | null
  gateway_endpoint: string | null
  xtcp_retry?: XtcpRetry | null
  xtcp_fallback?: string | null
}

export type VisitorDraft = Pick<VisitorAccess, 'enabled' | 'listen' | 'gateway_endpoint' | 'xtcp_retry' | 'xtcp_fallback'>

export type P2pProbeStage = 'request_missing' | 'challenge_unconfirmed' | 'confirmed'

export type ProxyDiagnostic = {
  path: string
  label: string
  protocol: string
  port: number | null
  provider: string
  target: string
  visitor_count: number | null
  state: string
  detail: string
  active: number
  established: string
  failed: string
  p2p: {
    enabled: boolean
    provider_ready: boolean
    active: number
    established: string
    failed: string
    fallback: string
    direct_to_relay: string
    relay_to_direct: string
    client_cooldown_relay?: string
    client_retry_budget_relay?: string
    last_path: 'direct' | 'relay' | null
    last_failure: string | null
    last_failure_detail?: string | null
    last_failure_ms?: number | null
    last_failure_probe?: { visitor: P2pProbeStage; provider: P2pProbeStage } | null
  } | null
}

export type EndpointDiagnostic = {
  id: string
  name: string
  address: string
  enabled: boolean
  status: string
  active_listeners: number
  active_connections: number
  bytes_up: string | null
  bytes_down: string | null
  capabilities: string[]
  routes: Array<{ id: string; label: string; host: string; kind: string; enabled: boolean }>
  reason: string
  traffic_reported: boolean
}

export type ProxyDiagnosticsSnapshot = {
  mappings: ProxyDiagnostic[]
  endpoints: EndpointDiagnostic[]
}

const mappingVisitors = (path: string) => `/mapping-visitors/${encodeURIComponent(path)}`

export const listVisitors = (path: string, signal?: AbortSignal) =>
  api<VisitorAccess[]>(mappingVisitors(path), 'GET', undefined, signal)
export const saveVisitor = (path: string, device: string, draft: VisitorDraft, signal?: AbortSignal) =>
  api<{ enabled: boolean }>(`${mappingVisitors(path)}/${encodeURIComponent(device)}`, 'PUT', draft, signal)
export const removeVisitor = (path: string, device: string, signal?: AbortSignal) =>
  api<{ deleted: boolean }>(`${mappingVisitors(path)}/${encodeURIComponent(device)}`, 'DELETE', undefined, signal)
export const loadDiagnostics = async (): Promise<ProxyDiagnosticsSnapshot> => {
  const result = await api<ProxyDiagnosticsSnapshot | ProxyDiagnostic[]>('/proxy-diagnostics')
  // 兼容旧服务端，避免前端升级期间诊断页面整体不可用。
  return Array.isArray(result) ? { mappings: result, endpoints: [] } : {
    mappings: result.mappings ?? [],
    endpoints: result.endpoints ?? [],
  }
}
