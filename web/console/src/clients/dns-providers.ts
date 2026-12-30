import type { DdnsProvider, DnsCredentialProvider } from './ddns-api'

export const providers: Array<{ value: DdnsProvider; label: string }> = [
  { value: 'cloudflare', label: 'Cloudflare' }, { value: 'ali_dns', label: '阿里云 DNS' },
  { value: 'dnspod', label: 'DNSPod（传统令牌）' }, { value: 'route53', label: 'Amazon Route 53' },
  { value: 'digitalocean', label: 'DigitalOcean' }, { value: 'linode', label: 'Linode' },
  { value: 'vultr', label: 'Vultr' }, { value: 'godaddyv3', label: 'GoDaddy v3' },
  { value: 'huaweicloud', label: '华为云 DNS' }, { value: 'baiducloud', label: '百度智能云 DNS' },
  { value: 'porkbun', label: 'Porkbun' }, { value: 'vercel', label: 'Vercel' },
  { value: 'netlify', label: 'Netlify' }, { value: 'gandiv5', label: 'Gandi LiveDNS' },
  { value: 'custom_webhook', label: '自定义 Webhook' },
]

/** 签发专用服务商不进入动态 DNS 的任务选项。 */
export const credentialProviders: Array<{ value: DnsCredentialProvider; label: string }> = [
  ...providers,
  { value: 'tencentcloud', label: '腾讯云 DNSPod（SecretId）' },
  { value: 'dnsla', label: 'DNS.LA' },
  { value: 'gname', label: 'Gname' },
]

export function credentialUsage(provider: DnsCredentialProvider) {
  if (provider === 'dnspod' || provider === 'custom_webhook') return '动态 DNS'
  return providers.some(item => item.value === provider) ? '动态 DNS、SSL证书' : 'SSL证书'
}

export function providerLabel(provider: DnsCredentialProvider) {
  return credentialProviders.find(item => item.value === provider)?.label ?? '未知服务商'
}
