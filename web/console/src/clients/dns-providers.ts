import type { DdnsProvider } from './ddns-api'

export const providers: Array<{ value: DdnsProvider; label: string }> = [
  { value: 'cloudflare', label: 'Cloudflare' }, { value: 'ali_dns', label: '阿里云 DNS' },
  { value: 'dnspod', label: '腾讯云 DNSPod' }, { value: 'route53', label: 'Amazon Route 53' },
  { value: 'digitalocean', label: 'DigitalOcean' }, { value: 'linode', label: 'Linode' },
  { value: 'vultr', label: 'Vultr' }, { value: 'godaddyv3', label: 'GoDaddy v3' },
  { value: 'huaweicloud', label: '华为云 DNS' }, { value: 'baiducloud', label: '百度智能云 DNS' },
  { value: 'porkbun', label: 'Porkbun' }, { value: 'vercel', label: 'Vercel' },
  { value: 'netlify', label: 'Netlify' }, { value: 'gandiv5', label: 'Gandi LiveDNS' },
  { value: 'custom_webhook', label: '自定义 Webhook' },
]

export function providerLabel(provider: DdnsProvider) { return providers.find(item => item.value === provider)?.label ?? '未知服务商' }
