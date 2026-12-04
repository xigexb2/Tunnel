// 由服务端 OpenAPI 定义生成，请运行 pnpm generate:api 更新。

export type Account = {
  enabled: boolean
  must_change: boolean
  revision: Decimal
  role: AccountRole
  username: string
}

export type AccountRole = ("admin" | "maintainer" | "operator" | "viewer")

export type Client = {
  access: ClientAccess
  capabilities: ((ClientCapabilities) | (null))
  certificate: (string | null)
  control_heartbeat_secs: (number | null)
  default_relay_compression: (boolean | null)
  default_relay_protocol: ((RelayProtocol) | (null))
  id: string
  label: string
  last_connected_at: (number | null)
  last_peer_generation: (number | null)
  online: boolean
  peer_generation: (number | null)
  profile: ((ClientProfile) | (null))
  relay_protocols: Array<RelayProtocol>
  rotate: boolean
}

export type ClientAccess = (({
  type: ("direct")
}) | ({
  authentication: ("independent" | "shared")
  profile_id: string
  type: ("mqtt")
}))

export type ClientAccessInput = (({
  type: ("direct")
}) | ({
  authentication: ("shared")
  profile_id: string
  type: ("mqtt")
}) | ({
  authentication: ("independent")
  credential_ref: string
  profile_id: string
  type: ("mqtt")
}))

export type ClientCapabilities = {
  config_snapshot: boolean
  p2p: boolean
  proxy_protocol: boolean
  udp_session: boolean
}

export type ClientKey = {
  client_key: string
}

export type ClientPage = {
  items: Array<Client>
  page: number
  page_size: number
  total: number
}

export type ClientProfile = {
  annotations: Record<string, string>
  feature_gates: Record<string, boolean>
  metadata: Record<string, string>
}

export type ConsoleSnapshot = {
  clients: Array<Client>
  mappings: Array<Mapping>
  status: Status
}

export type CredentialChallenge = {
  id: string
  public_key: string
}

export type CredentialEnvelope = {
  challenge_id: string
  ciphertext: string
  nonce: string
  public_key: string
}

export type Decimal = string

export type Error = {
  code?: string
  error: string
  field_errors?: Record<string, string>
  trace_id?: string
}

export type HttpHeaderRule = {
  name: string
  source: ("fixed" | "request_header" | "source_ip" | "source_port")
  value?: string
}

export type Mapping = ((MappingInput) & (MappingConfigVersion) & (MappingRelay) & ({
  drain_until?: (number | null)
  effective_relay_compression: (boolean | null)
  effective_relay_protocol: ((RelayProtocol) | (null))
  listening?: boolean
  relay_protocol_source: ("mapping" | "provider")
}))

export type MappingConfigVersion = {
  applied_revision: Decimal
  config_error: (string | null)
  config_state: ("pending" | "committed" | "applied" | "failed")
  desired_mapping?: ((MappingInput) | (null))
  desired_revision: Decimal
  operation_id: (string | null)
}

export type MappingInput = {
  enabled: boolean
  kind: ("tcp" | "udp" | "stcp" | "sudp" | "xtcp")
  label: string
  path: string
  port?: number
  provider: string
  proxy_protocol?: ("v2" | null)
  relay_compression?: (boolean | null)
  relay_protocol?: ((RelayProtocol) | (null))
  target: string
  target_adapter?: TargetAdapter
  target_idle_ms?: number
  target_protocol?: TargetProtocol
  udp_policy?: {
    responses: number
    timeout_ms: number
  }
}

export type MappingRelay = {
  effective_relay_compression?: (boolean | null)
  effective_relay_protocol?: ((RelayProtocol) | (null))
  relay_compression?: (boolean | null)
  relay_protocol?: ((RelayProtocol) | (null))
  relay_protocol_source?: ("mapping" | "provider")
  target_adapter?: TargetAdapter
  target_idle_ms?: number
  target_protocol?: TargetProtocol
}

export type MqttProfileSummary = {
  allow_shared: boolean
  id: string
  label: string
}

export type NativeIngressStatus = {
  address: string
  max_ports_per_provider: number
  ports: Array<[number, number]>
}

export type Project = {
  id: string
  name: string
  owner: string
  role: ("owner" | "editor" | "viewer")
}

export type RelayProtocol = ("tcp" | "kcp" | "quic" | "websocket" | "wss" | "mqtt")

export type RouteMetrics = {
  active: number
  datagrams_down: Decimal
  datagrams_up: Decimal
  download: Decimal
  established: Decimal
  failed: Decimal
  upload: Decimal
}

export type Status = {
  datagrams_down: Decimal
  datagrams_up: Decimal
  download: Decimal
  native: ((NativeIngressStatus) | (null))
  online: number
  route_metrics: Record<string, RouteMetrics>
  udp_active: number
  upload: Decimal
  work_latency: ((WorkLatency) | (null))
}

export type TargetAdapter = {
  encoding: TargetEncoding
  key?: string
  method: ("GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS")
  path: string
  request_headers?: Array<HttpHeaderRule>
}

export type TargetEncoding = ("raw" | "query" | "json" | "form" | "multipart")

export type TargetProtocol = ("tcp" | "udp" | "http" | "https" | "ws" | "wss")

export type VisitorMappingInput = {
  device: string
  gateway_endpoint?: string
  listen: string
  mapping: MappingInput
}

export type WorkLatency = {
  age_ms: number
  milliseconds: number
}
