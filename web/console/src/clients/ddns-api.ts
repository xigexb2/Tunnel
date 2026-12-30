import { api } from '../api'

export type DdnsMode = 'server_managed' | 'client_managed' | 'hybrid'
export type DdnsAddressFamily = 'ipv4' | 'ipv6'
export type DdnsRecordType = 'A' | 'AAAA' | 'TXT' | 'CNAME' | 'MX' | 'SRV' | 'CAA' | 'NS' | 'PTR'
export type DdnsProvider = 'cloudflare' | 'ali_dns' | 'dnspod' | 'route53' | 'digitalocean' | 'linode' | 'vultr' | 'godaddyv3' | 'huaweicloud' | 'baiducloud' | 'porkbun' | 'vercel' | 'netlify' | 'gandiv5' | 'custom_webhook'
export type DnsCredentialProvider = DdnsProvider | 'tencentcloud' | 'dnsla' | 'gname'
export type DdnsCredential = { credential_id: string; provider: DnsCredentialProvider; revision: string; updated_at: number }
export type DdnsCredentialInput = { credential_id: string; provider: DnsCredentialProvider; credentials: Record<string, string>; revision?: string }
export type DdnsTask = {
  id: string; client_id: string; name: string; remark: string; mode: DdnsMode; provider: DdnsProvider
  credential_id: string | null; zone: string; record_name: string; record_kind: DdnsRecordType; record_type: DdnsAddressFamily
  enabled: boolean; interval_secs: number; min_change_interval_secs: number; confirm_samples: number
  revision: number; probe_urls: string[]; ttl: number
  state?: { state?: string; last_success_at?: number | null; failure_code?: string | null }
}
export type DdnsTaskRow = { task: DdnsTask; state: NonNullable<DdnsTask['state']>; updated_at: number }
export type DdnsTaskInput = {
  client_id: string; name: string; remark: string; mode: DdnsMode; provider: DdnsProvider; credential_id?: string
  zone: string; record_name: string; record_kind: DdnsRecordType; record_type: DdnsAddressFamily; enabled: boolean
  interval_secs: number; min_change_interval_secs: number; confirm_samples: number
  probe_urls: string[]; client_fallback: false; ttl: number
}
export const listDdnsCredentials = (signal?: AbortSignal) => api<DdnsCredential[]>('/ddns/credentials', 'GET', undefined, signal)
export const saveDdnsCredential = (input: DdnsCredentialInput, signal?: AbortSignal) =>
  api<DdnsCredential>('/ddns/credentials', 'POST', input, signal)
export const removeDdnsCredential = (id: string, signal?: AbortSignal) =>
  api<{ deleted: boolean }>(`/ddns/credentials/${encodeURIComponent(id)}`, 'DELETE', undefined, signal)
export const listDdnsTasks = (signal?: AbortSignal) => api<DdnsTaskRow[]>('/ddns', 'GET', undefined, signal)
export const createDdnsTask = (input: DdnsTaskInput, signal?: AbortSignal) =>
  api<{ task: DdnsTask }>('/ddns', 'POST', input, signal)
export const removeDdnsTask = (id: string, signal?: AbortSignal) =>
  api<{ deleted: boolean }>(`/ddns/${encodeURIComponent(id)}`, 'DELETE', undefined, signal)
export const manualDdnsRecord = (
  id: string,
  input: { address?: string; value?: { kind: 'text'; record_type: DdnsRecordType; value: string } },
  signal?: AbortSignal,
) => api<{ accepted: boolean }>(`/ddns/${encodeURIComponent(id)}/record`, 'PUT', input, signal)
