import { api } from '../api'

export type ProtocolLabel = { label: string; enabled: boolean }
export type ProtocolEntry = {
  id: string
  name: string
  display_name: string
  label_override: ProtocolLabel | null
  description: string
  ingresses: { name: string; enabled: boolean }[]
}

export function protocolCatalog(signal: AbortSignal) {
  return api<ProtocolEntry[]>('/protocol-catalog', 'GET', undefined, signal)
}

const protocolLabelPath = (id: string) => `/protocol-catalog/${encodeURIComponent(id)}/label`
export const saveProtocolLabel = (id: string, label: ProtocolLabel, signal: AbortSignal) =>
  api<ProtocolLabel>(protocolLabelPath(id), 'PUT', label, signal)
export const clearProtocolLabel = (id: string, signal: AbortSignal) =>
  api<{ label_override: null }>(protocolLabelPath(id), 'DELETE', undefined, signal)
