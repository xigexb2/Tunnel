import { api } from '../../api'
import type { AcmeOptions, SigningInput } from './acme-options'

export type DnsCredential = 'api_token' | 'access_key_id' | 'access_key_secret' | 'secret_id' | 'secret_key' | 'region'
export type DnsCredentials = Partial<Record<DnsCredential, string>>
type DnsField = { name: DnsCredential; label: string }
const token = (name = 'API Token'): DnsField[] => [{ name: 'api_token', label: name }]
const pair = (id = 'Access Key ID', secret = 'Secret Access Key'): DnsField[] => [
  { name: 'access_key_id', label: id }, { name: 'access_key_secret', label: secret },
]

export const dnsProviders = {
  cloudflare: { label: 'Cloudflare', fields: token() },
  alidns: { label: '阿里云 DNS', fields: pair('AccessKey ID', 'AccessKey Secret') },
  tencentcloud: {
    label: '腾讯云 DNSPod',
    fields: [{ name: 'secret_id', label: 'SecretId' }, { name: 'secret_key', label: 'SecretKey' }],
  },
  route53: { label: 'Amazon Route 53', fields: pair() },
  huaweicloud: { label: '华为云 DNS', fields: [...pair(), { name: 'region', label: '区域（Region）' }] },
  baiducloud: { label: '百度智能云 DNS', fields: pair() },
  jdcloud: { label: '京东云 DNS', fields: pair('Access Key ID', 'Access Key Secret') },
  dnsla: { label: 'DNS.LA', fields: pair('API ID', 'API Secret') },
  gname: { label: 'Gname', fields: pair('App ID', 'App Key') },
  digitalocean: { label: 'DigitalOcean', fields: token() },
  godaddyv3: { label: 'GoDaddy v3', fields: token('Personal Access Token') },
  porkbun: { label: 'Porkbun', fields: pair('API Key', 'Secret API Key') },
  linode: { label: 'Linode', fields: token() },
  vultr: { label: 'Vultr', fields: token('API Key') },
  vercel: { label: 'Vercel', fields: token() },
  netlify: { label: 'Netlify', fields: token() },
  gandiv5: { label: 'Gandi LiveDNS', fields: token('Personal Access Token') },
} satisfies Record<string, { label: string; fields: DnsField[] }>

export type DnsProvider = keyof typeof dnsProviders
export type RenewalPolicyInput = {
  provider: DnsProvider | 'http01'
  email: string
  enabled: boolean
  revision: number
  renew_before_days: number
}
export type RenewalPolicy = RenewalPolicyInput & {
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
export type RenewalWrite = RenewalPolicyInput & SigningInput & { credentials?: DnsCredentials }

const renewalPath = (host: string) => '/public-domains/' + encodeURIComponent(host) + '/renewal'

export const readRenewal = (host: string, signal: AbortSignal) =>
  api<RenewalView>(renewalPath(host), 'GET', undefined, signal)

export const saveRenewal = (
  host: string, input: RenewalWrite, signal: AbortSignal,
) => api<RenewalView>(renewalPath(host), 'PUT', input, signal)

export const runRenewal = (host: string, revision: number, signal: AbortSignal) =>
  api<RenewalView>(renewalPath(host) + '/run', 'POST', { revision }, signal)

export const deleteRenewal = (host: string, revision: number, signal: AbortSignal) =>
  api<{ deleted: boolean }>(renewalPath(host) + '?revision=' + revision, 'DELETE', undefined, signal)
