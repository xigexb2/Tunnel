export type RelayProtocol = 'tcp' | 'kcp' | 'quic' | 'websocket' | 'wss'

export type Device = {
  id: string
  label: string
  role: 'provider' | 'visitor'
  rotate: boolean
  online: boolean
  relay_protocols?: RelayProtocol[]
  default_relay_protocol?: RelayProtocol | null
  default_relay_compression?: boolean | null
  certificate?: string | null
  peer_generation?: number | null
  capabilities?: { udp_session?: boolean; proxy_protocol?: boolean; p2p?: boolean; config_snapshot?: boolean } | null
  profile?: {
    feature_gates?: Record<string, boolean>
    metadata?: Record<string, string>
    annotations?: Record<string, string>
  } | null
}

export type MappingInput = {
  path: string
  label: string
  kind: 'tcp' | 'udp' | 'stcp' | 'sudp' | 'xtcp'
  provider: string
  visitor?: string
  port?: number
  udp_policy?: { responses: number; timeout_ms: number }
  proxy_protocol?: 'v1' | 'v2' | null
  relay_protocol?: RelayProtocol | null
  relay_compression?: boolean | null
  target: string
  enabled: boolean
}

export type MappingConfigVersion = {
  desired_revision?: string
  applied_revision?: string | null
  operation_id?: string | null
  config_state?: 'pending' | 'committed' | 'applied' | 'failed'
  config_error?: string | null
  desired_mapping?: MappingInput | null
}

export type MappingRelay = {
  relay_protocol?: RelayProtocol | null
  effective_relay_protocol?: RelayProtocol | null
  relay_protocol_source?: 'mapping' | 'provider'
  relay_compression?: boolean | null
  effective_relay_compression?: boolean | null
}

export type Mapping = MappingInput & MappingConfigVersion & MappingRelay & { listening?: boolean }

export type RouteMetrics = {
  active: number
  established: string
  failed: string
  upload: string
  download: string
  datagrams_up: string
  datagrams_down: string
}

export type Status = {
  online: number
  work_latency?: { milliseconds: number; age_ms: number } | null
  upload: string
  download: string
  udp_active?: number
  datagrams_up?: string
  datagrams_down?: string
  native?: { address: string; ports: [number, number][]; max_ports_per_provider: number } | null
  route_metrics?: Record<string, RouteMetrics>
}
export type Account = {
  username: string
  role: 'admin' | 'operator' | 'viewer'
  must_change: boolean
  enabled?: boolean
  revision?: string
}
export type Project = { id: string; owner: string; name: string; role: 'owner' | 'editor' | 'viewer' }

let projectId: string | undefined
let scope = new AbortController()

export function setConsoleProject(id: string | undefined) {
  if (projectId === id) return
  scope.abort()
  scope = new AbortController()
  projectId = id
}

export function projectRequest() {
  return {
    headers: projectId ? { 'X-Xigexb-Project': projectId } : undefined,
    signal: scope.signal,
  }
}

export class ApiError extends Error {
  constructor(public status: number, text: string) {
    super(text)
  }
}

export async function api<T>(path: string, method = 'GET', data?: unknown, signal?: AbortSignal): Promise<T> {
  const timeout = AbortSignal.timeout(12_000)
  const project = projectRequest()
  const response = await fetch('/api/v1' + path, {
    method,
    signal: AbortSignal.any(signal ? [signal, timeout, project.signal] : [timeout, project.signal]),
    headers: { 'Content-Type': 'application/json', 'X-Xigexb-Request': '1', ...project.headers },
    body: data === undefined ? undefined : JSON.stringify(data),
  })
  if (!response.ok) {
    const payload = await response.json().catch((): null => null) as { error?: string } | null
    throw new ApiError(response.status, payload?.error ?? '请求失败，请稍后重试')
  }
  if (response.status === 204) return undefined as T
  return await response.json() as T
}
