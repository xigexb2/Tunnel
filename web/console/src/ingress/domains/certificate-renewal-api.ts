import { api } from '../../api'

export type DnsProvider = 'cloudflare' | 'alidns' | 'tencentcloud' | 'route53'
export type DnsCredential = 'api_token' | 'access_key_id' | 'access_key_secret' | 'secret_id' | 'secret_key'
export type DnsCredentials = Partial<Record<DnsCredential, string>>

export const dnsProviders: Record<DnsProvider, { label: string; fields: { name: DnsCredential; label: string }[] }> = {
  cloudflare: { label: 'Cloudflare', fields: [{ name: 'api_token', label: 'API Token' }] },
  alidns: {
    label: '阿里云 DNS',
    fields: [
      { name: 'access_key_id', label: 'AccessKey ID' },
      { name: 'access_key_secret', label: 'AccessKey Secret' },
    ],
  },
  tencentcloud: {
    label: '腾讯云 DNSPod',
    fields: [
      { name: 'secret_id', label: 'SecretId' },
      { name: 'secret_key', label: 'SecretKey' },
    ],
  },
  route53: {
    label: 'Amazon Route 53',
    fields: [
      { name: 'access_key_id', label: 'Access Key ID' },
      { name: 'access_key_secret', label: 'Secret Access Key' },
    ],
  },
}

export type RenewalPolicyInput = { provider: DnsProvider; email: string; enabled: boolean; revision: number }
export type RenewalPolicy = RenewalPolicyInput & {
  status: 'idle' | 'scheduled' | 'running' | 'succeeded' | 'failed'
  next_attempt_at: number | null
  last_attempt_at: number | null
  last_success_at: number | null
  last_error: string | null
}
export type RenewalView = { available: boolean; policy: RenewalPolicy | null }

const renewalPath = (host: string) => '/public-domains/' + encodeURIComponent(host) + '/renewal'

export const readRenewal = (host: string, signal: AbortSignal) =>
  api<RenewalView>(renewalPath(host), 'GET', undefined, signal)

export const saveRenewal = (
  host: string, input: RenewalPolicyInput & { credentials?: DnsCredentials }, signal: AbortSignal,
) => api<RenewalView>(renewalPath(host), 'PUT', input, signal)

export const runRenewal = (host: string, revision: number, signal: AbortSignal) =>
  api<RenewalView>(renewalPath(host) + '/run', 'POST', { revision }, signal)

export const deleteRenewal = (host: string, revision: number, signal: AbortSignal) =>
  api<{ deleted: boolean }>(renewalPath(host) + '?revision=' + revision, 'DELETE', undefined, signal)
