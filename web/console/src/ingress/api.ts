import { api } from '../api'

export type PortScope = 'global' | 'account' | 'provider'
export type PortGroupDraft = { name: string; enabled: boolean; scope: PortScope; assignee: string }
export type PortGroup = PortGroupDraft & { id: string; builtin: boolean }
export type PortEntry = {
  port: number
  group_id: string
  group_name: string
  enabled: boolean
  group_enabled: boolean
  tcp_allocated: boolean
  udp_allocated: boolean
}
export type PortResources = {
  required: boolean
  entries: PortEntry[]
  groups: PortGroup[]
  providers: { id: string; owner: string; label: string }[]
}
export type AccessAction = 'allow' | 'deny'
export type Rule = { cidr: string; priority: number; action: AccessAction; enabled: boolean }
export type SecurityDraft = {
  name: string
  description: string
  enabled: boolean
  default_action: AccessAction
  rules: Rule[]
}
export type SecurityGroup = SecurityDraft & { id: string }
export type SecurityResources = { groups: SecurityGroup[]; bindings: { path: string; group_id: string }[] }

export const getPorts = () => api<PortResources>('/port-resources')
export const getSecurity = () => api<SecurityResources>('/security-groups')
export const getPortOptions = (provider: string, kind: string) => {
  const query = new URLSearchParams({ provider, kind, include_policy: 'true' })
  return api<{ required: boolean; ports: { port: number; group_name: string }[] }>(`/port-resources/available?${query}`)
}
export const getDecision = (id: string, ip: string) => {
  const query = new URLSearchParams({ ip })
  return api<{ action: AccessAction; rule_index: number | null }>(`/security-groups/${id}/preview?${query}`)
}
export const bindSecurity = (path: string, groupId: string | null) => {
  const encodedPath = path.split('/').map(encodeURIComponent).join('/')
  return api(`/security-bindings${encodedPath}`, 'PUT', { group_id: groupId })
}
