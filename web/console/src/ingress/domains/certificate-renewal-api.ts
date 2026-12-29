import { api } from '../../api'
import type { AcmeOptions, SigningInput } from './acme-options'

export const dnsProviders = {
  cloudflare: { label: 'Cloudflare' },
  alidns: { label: '阿里云 DNS' },
  tencentcloud: { label: '腾讯云 DNSPod' },
  route53: { label: 'Amazon Route 53' },
  huaweicloud: { label: '华为云 DNS' },
  baiducloud: { label: '百度智能云 DNS' },
  dnsla: { label: 'DNS.LA' },
  gname: { label: 'Gname' },
  digitalocean: { label: 'DigitalOcean' },
  godaddyv3: { label: 'GoDaddy v3' },
  porkbun: { label: 'Porkbun' },
  linode: { label: 'Linode' },
  vultr: { label: 'Vultr' },
  vercel: { label: 'Vercel' },
  netlify: { label: 'Netlify' },
  gandiv5: { label: 'Gandi LiveDNS' },
}

export type DnsProvider = keyof typeof dnsProviders
export type DnsCredentialRef = { credential_id: string; provider: DnsProvider }
export type RenewalPolicyInput = {
  provider: DnsProvider | 'http01'
  email: string
  enabled: boolean
  revision: number
  renew_before_days: number
}
export type RenewalPolicy = RenewalPolicyInput & {
  credential_id?: string | null
  options: AcmeOptions
  eab_configured: boolean
  custom_key_configured: boolean
  status: 'idle' | 'scheduled' | 'running' | 'succeeded' | 'failed' | 'exhausted'
  failure_count?: number
  next_attempt_at: number | null
  last_attempt_at: number | null
  last_success_at: number | null
  last_error: string | null
}
export type RenewalView = { available: boolean; policy: RenewalPolicy | null }
export type RenewalWrite = RenewalPolicyInput & SigningInput & { credential_id?: string }

const renewalPath = (host: string) => '/public-domains/' + encodeURIComponent(host) + '/renewal'
export const renewalCredentialsPath = (host: string) => renewalPath(host) + '/credentials'

export const readRenewal = (host: string, signal: AbortSignal) =>
  api<RenewalView>(renewalPath(host), 'GET', undefined, signal)

export const saveRenewal = (
  host: string, input: RenewalWrite, signal: AbortSignal,
) => api<RenewalView>(renewalPath(host), 'PUT', input, signal)

export const runRenewal = (host: string, revision: number, signal: AbortSignal) =>
  api<RenewalView>(renewalPath(host) + '/run', 'POST', { revision }, signal)

export const deleteRenewal = (host: string, revision: number, signal: AbortSignal) =>
  api<{ deleted: boolean }>(renewalPath(host) + '?revision=' + revision, 'DELETE', undefined, signal)
