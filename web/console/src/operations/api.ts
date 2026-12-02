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
export type PortPublication = 'not_applicable' | 'publication_unknown' | 'host_network'
  | 'loopback_only' | 'bridge_published' | 'bridge_unpublished'

export type ProxyDiagnostic = {
  path: string
  label: string
  protocol: string
  port: number | null
  port_publication?: PortPublication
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

const mappingVisitors = (path: string) => `/mapping-visitors/${encodeURIComponent(path)}`

export const listVisitors = (path: string, signal?: AbortSignal) =>
  api<VisitorAccess[]>(mappingVisitors(path), 'GET', undefined, signal)
export const saveVisitor = (path: string, device: string, draft: VisitorDraft, signal?: AbortSignal) =>
  api<{ enabled: boolean }>(`${mappingVisitors(path)}/${encodeURIComponent(device)}`, 'PUT', draft, signal)
export const removeVisitor = (path: string, device: string, signal?: AbortSignal) =>
  api<{ deleted: boolean }>(`${mappingVisitors(path)}/${encodeURIComponent(device)}`, 'DELETE', undefined, signal)
export const loadDiagnostics = () => api<ProxyDiagnostic[]>('/proxy-diagnostics')
