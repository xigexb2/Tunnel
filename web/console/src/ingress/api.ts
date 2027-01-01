import { api } from '../api'

export type PortScope = 'global' | 'account' | 'provider'
export type PortGroupDraft = { name: string; enabled: boolean; scope: PortScope; assignee: string; endpoint_ids: string[] }
export type PortGroup = PortGroupDraft & { id: string }
export type PortUsage = 'available' | 'allocated' | 'used' | 'occupied'
export type PortEntry = {
  port: number
  group_id: string
  group_name: string
  endpoint_id: string | null
  endpoint_ids?: string[]
  enabled: boolean
  group_enabled: boolean
  tcp_allocated: boolean
  udp_allocated: boolean
  usage: PortUsage
  tcp_usage: PortUsage
  udp_usage: PortUsage | null
}
export type PortResources = {
  probe_interval_seconds?: number
  required: boolean
  allowed_ranges?: [number, number][]
  entries: PortEntry[]
  groups: PortGroup[]
  providers: { id: string; owner: string; label: string }[]
  page: number
  page_size: number
  total: number
}
export type AccessAction = 'allow' | 'deny'
export const securityProtocols = ['tcp', 'udp', 'http', 'https', 'tcpmux', 'stcp', 'sudp', 'xtcp'] as const
export type SecurityProtocol = typeof securityProtocols[number]
export type Rule = {
  cidr: string
  priority: number
  action: AccessAction
  enabled: boolean
  protocol?: SecurityProtocol | null
  port_start?: number | null
  port_end?: number | null
  remark?: string | null
}
export type SecurityProbe = { ip: string; protocol: SecurityProtocol; localPort?: number | null }
export type SecurityDraft = {
  name: string
  description: string
  enabled: boolean
  global_enabled: boolean
  global_order: number
  global_forced: boolean
  default_action: AccessAction
  rules: Rule[]
}
export type SecurityGroup = SecurityDraft & { id: string; revision: string }
export type SecurityBindingSpec = { group_id: string; bind_order: number }
export type SecurityResources = {
  groups: SecurityGroup[]
  bindings?: ({ path: string } & SecurityBindingSpec)[]
  client_bindings?: ({ client_id: string } & SecurityBindingSpec)[]
  endpoint_bindings?: ({ endpoint_id: string } & SecurityBindingSpec)[]
}
export type SecurityImpact = { paths: string[]; clients?: string[]; endpoints?: string[]; revision: string }

export function getPorts(page: number, pageSize: number, filters: { keyword: string; group: string; status: string; occupation: string }) {
  const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) })
  if (filters.keyword) params.set('keyword', filters.keyword)
  if (filters.group) params.set('group_id', filters.group)
  if (filters.status) params.set('status', filters.status)
  if (filters.occupation) params.set('occupation', filters.occupation)
  return api<PortResources>(`/port-resources/entries?${params}`)
}
export const testPort = (port: number) => api<PortEntry>(`/port-resources/entries/${port}/test`)
export const getSecurity = (signal?: AbortSignal) => api<SecurityResources>('/security-groups', 'GET', undefined, signal)
export const getPortOptions = (provider: string, kind: string, endpointId?: string | null) => {
  const query = new URLSearchParams({ provider, kind, include_policy: 'true' })
  if (endpointId) query.set('endpoint_id', endpointId)
  return api<{ required: boolean; ports: { port: number; group_name: string }[] }>(`/port-resources/available?${query}`)
}
export const getDecision = (id: string, probe: SecurityProbe) => {
  const query = new URLSearchParams({ ip: probe.ip, protocol: probe.protocol })
  if (probe.localPort != null) query.set('local_port', String(probe.localPort))
  return api<{ action: AccessAction; rule_index: number | null; group_enabled: boolean }>(`/security-groups/${encodeURIComponent(id)}/preview?${query}`)
}
const securityGroupPath = (id: string) => `/security-groups/${encodeURIComponent(id)}`

export const getSecurityImpact = (id: string, signal: AbortSignal) =>
  api<SecurityImpact>(`${securityGroupPath(id)}/impact`, 'GET', undefined, signal)

export const disableSecurityGroup = (id: string, revision: string) =>
  api<{ disabled: true; paths: string[]; revocation_requested: true }>(`${securityGroupPath(id)}/disable`, 'POST', { revision })
export const enableSecurityGroup = (id: string, revision: string) =>
  api<{ enabled: true; paths: string[] }>(`${securityGroupPath(id)}/enable`, 'POST', { revision })

export const replaceSecurityGroup = (id: string, sourceRevision: string, target: SecurityGroup) =>
  api<{ group_id: string; paths: string[]; revocation_requested: true }>(`${securityGroupPath(id)}/replace`, 'POST', {
    source_revision: sourceRevision, target_id: target.id, target_revision: target.revision,
  })

export const deleteSecurityGroup = (id: string) => api(securityGroupPath(id), 'DELETE')

export const bindSecurity = (path: string, bindings: SecurityBindingSpec[], signal?: AbortSignal) => {
  const encodedPath = path.split('/').map(encodeURIComponent).join('/')
  return api(`/security-bindings${encodedPath}`, 'PUT', { bindings }, signal)
}

export const bindClientSecurity = (clientId: string, bindings: SecurityBindingSpec[], signal?: AbortSignal) =>
  api(`/clients/${encodeURIComponent(clientId)}/security-group`, 'PUT', { bindings }, signal)
export const bindEndpointSecurity = (endpointId: string, bindings: SecurityBindingSpec[], signal?: AbortSignal) =>
  api(`/endpoints/${encodeURIComponent(endpointId)}/security-group`, 'PUT', { bindings }, signal)
