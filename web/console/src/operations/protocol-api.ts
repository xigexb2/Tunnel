import { api } from '../api'

export type ProtocolEntry = {
  id: string
  name: string
  description: string
  ingresses: { name: string; enabled: boolean }[]
}

export function protocolCatalog() {
  return api<ProtocolEntry[]>('/protocol-catalog')
}
