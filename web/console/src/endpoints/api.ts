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
export type EndpointDraft = { name: string; address: string; enabled: boolean }
export const getEndpoints = (signal?: AbortSignal) => api<EndpointResources>('/endpoints', 'GET', undefined, signal)
export const createEndpoint = (input: EndpointDraft) => api<EndpointNode>('/endpoints', 'POST', input)
export const updateEndpoint = (id: string, input: EndpointDraft) => api<EndpointNode>(`/endpoints/${encodeURIComponent(id)}`, 'PATCH', input)
export const deleteEndpoint = (id: string) => api(`/endpoints/${encodeURIComponent(id)}`, 'DELETE')
export const drainEndpoint = (id: string) => api(`/endpoints/${encodeURIComponent(id)}/drain`, 'POST')
