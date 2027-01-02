import { api } from '../api'

export type EndpointStatus = 'online' | 'offline' | 'draining' | 'disabled'
export type EndpointNode = {
  id: string
  name: string
  address: string
  enabled: boolean
  status: EndpointStatus
  active_listeners: number
  active_connections: number
  capabilities: string[]
}
export type EndpointResources = { endpoints: EndpointNode[] }
export type EndpointCreated = { endpoint: EndpointNode; registration_key: string }
export type EndpointDraft = { name: string; address: string; enabled: boolean }
export type EndpointCredentialStatus = {
  endpoint_id: string
  registration_key: { available: boolean; source: string; managed: boolean }
  certificate: { available: boolean; source: string; managed: boolean; generation: number; expires_at: number | null; revoked: boolean }
  root_ca: { available: boolean; source: string; managed: boolean }
  download_allowed: boolean
  rotation_allowed: boolean
  reason: string
}
export const getEndpoints = (signal?: AbortSignal) => api<EndpointResources>('/endpoints', 'GET', undefined, signal)
export const getEndpointCredentials = (id: string, signal?: AbortSignal) => api<EndpointCredentialStatus>(`/endpoints/${encodeURIComponent(id)}/credentials`, 'GET', undefined, signal)
export const createEndpoint = (input: EndpointDraft) => api<EndpointCreated>('/endpoints', 'POST', input)
export const updateEndpoint = (id: string, input: EndpointDraft) => api<EndpointNode>(`/endpoints/${encodeURIComponent(id)}`, 'PATCH', input)
export const deleteEndpoint = (id: string) => api(`/endpoints/${encodeURIComponent(id)}`, 'DELETE')
export const drainEndpoint = (id: string) => api(`/endpoints/${encodeURIComponent(id)}/drain`, 'POST')
