import { api } from '../../../api'
import { credentialApi } from '../../../accounts/credential-api'
import type { MqttProfileSummary } from '../../../generated/openapi'

export type BrokerSecurity = MqttProfileSummary['security']
export const securityOptions: { value: BrokerSecurity; label: string }[] = [
  { value: 'plain', label: '无 TLS' },
  { value: 'tls', label: 'TLS' },
  { value: 'pqc', label: 'PQC TLS' },
]

export function securityLabel(security: BrokerSecurity = 'pqc') {
  return securityOptions.find(option => option.value === security)?.label ?? '未知'
}

export type MqttRelayCredential = { username: string; has_password: boolean; has_tls_identity: boolean }

export type MqttRelayActivity = {
  online_devices: number
  waiting_devices: number
  connecting_devices: number
  retrying_devices: number
  observed_at: number | null
  last_connected_at: number | null
  last_failure: { stage: string; at: number } | null
}

export type MqttRelay = {
  id: string
  security: BrokerSecurity
  label: string
  host: string
  port: number
  namespace: string
  server_name: string
  enabled: boolean
  allow_shared: boolean
  has_ca: boolean
  server: MqttRelayCredential
  clients: (MqttRelayCredential & { ref: string })[]
  source: 'managed' | 'deployment'
  activity?: MqttRelayActivity | null
}

export type BrokerTlsIdentity = { cert_pem: string; key_pem: string }

type CredentialInput = { username: string; password?: string; tls_identity?: BrokerTlsIdentity | null }

export type MqttRelayInput = {
  security: BrokerSecurity
  label: string
  host: string
  port: number
  namespace: string
  server_name: string
  enabled: boolean
  allow_shared: boolean
  ca_pem?: string | null
  server: CredentialInput
  clients: (CredentialInput & { ref: string })[]
}

type MqttRelayPage = { items: MqttRelay[]; total: number; page: number; page_size: number }

const path = '/mqtt-relays'

export function mqttRelays(page: number, pageSize: number, search: string, signal: AbortSignal) {
  const query = new URLSearchParams({ page: String(page), page_size: String(pageSize) })
  if (search) query.set('search', search)
  return api<MqttRelayPage>(`${path}?${query}`, 'GET', undefined, signal)
}

export function saveMqttRelay(input: MqttRelayInput, id: string | undefined, signal: AbortSignal) {
  const requestPath = id ? `${path}/${encodeURIComponent(id)}` : path
  return credentialApi<MqttRelay>(requestPath, id ? 'PUT' : 'POST', input, signal)
}

export function deleteMqttRelay(id: string, signal: AbortSignal) {
  return api<void>(`${path}/${encodeURIComponent(id)}`, 'DELETE', undefined, signal)
}

export function brokerAddress(host: string, port: number) {
  return `${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}:${port}`
}
