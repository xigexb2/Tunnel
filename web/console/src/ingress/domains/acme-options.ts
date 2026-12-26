import type { AcmeAuthority, AcmeEab } from './acme-authority'
import type { RenewalPolicyInput } from './certificate-renewal-api'

export const algorithms = ['EC256', 'EC384', 'RSA2048', 'RSA3072', 'RSA4096', 'RSA8192'] as const
export const defaultMaxRetries = 5
export type AcmeOptions = {
  max_retries?: number
  additional_domains: string[]
  key_source: 'random' | 'reuse' | 'custom'
  key_algorithm: typeof algorithms[number]
  authority: AcmeAuthority | null
  validity_hours: number | null
  preferred_chain: string | null
  profile: string | null
  omit_common_name: boolean
  dns_resolvers: string[]
  dns_wait_seconds: number | null
  dns_timeout_seconds: number | null
  dns_ttl_seconds: number | null
  disable_cname: boolean
  disable_ari: boolean
}
export type SigningInput = { options: AcmeOptions; eab?: AcmeEab | null; custom_private_key_pem?: string }
type Provider = RenewalPolicyInput['provider']

export function minimumTtl(provider: Provider) {
  if (provider === 'cloudflare') return 120
  if (provider === 'godaddyv3') return 600
  return ['porkbun', 'linode', 'gandiv5'].includes(provider) ? 300 : 1
}

export function signingDraft(current?: AcmeOptions): AcmeOptions {
  return {
    max_retries: current?.max_retries ?? defaultMaxRetries,
    additional_domains: current?.additional_domains?.slice() ?? [],
    key_source: current?.key_source ?? 'random', key_algorithm: current?.key_algorithm ?? 'EC384',
    authority: current?.authority ?? null, validity_hours: current?.validity_hours ?? null,
    preferred_chain: current?.preferred_chain ?? null, profile: current?.profile ?? null,
    omit_common_name: current?.omit_common_name ?? true, disable_ari: current?.disable_ari ?? true,
    dns_resolvers: current?.dns_resolvers?.slice() ?? [], dns_wait_seconds: current?.dns_wait_seconds ?? null,
    dns_timeout_seconds: current?.dns_timeout_seconds ?? null, dns_ttl_seconds: current?.dns_ttl_seconds ?? null,
    disable_cname: current?.disable_cname ?? false,
  }
}

function numberInRange(value: number | null, min: number, max: number, label: string) {
  if (value == null) return null
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(label + '须为 ' + min + ' 至 ' + max + ' 的整数')
  }
  return value
}

function resolvers(raw: string) {
  const values = raw.trim() ? raw.trim().split(/[\s,，]+/) : []
  if (values.length > 10) throw new Error('最多填写 10 个 DNS 解析服务器')
  for (const endpoint of values) {
    if (endpoint.includes('://')) {
      let parsed: URL
      try { parsed = new URL(endpoint) } catch { throw new Error('DNS 解析服务器 URL 无效') }
      if (!['udp:', 'tcp:', 'tls:', 'dot:', 'https:', 'doh:', 'quic:', 'doq:'].includes(parsed.protocol)
        || !parsed.hostname || parsed.username || parsed.password || parsed.search || parsed.hash
        || (parsed.port !== '' && (!/^\d+$/.test(parsed.port) || Number(parsed.port) < 1 || Number(parsed.port) > 65535))) {
        throw new Error('DNS 解析服务器协议或地址无效')
      }
      continue
    }
    const [host, port, ...extra] = endpoint.split(':')
    const parts = host?.split('.') ?? []
    const first = Number(parts[0])
    if (parts.length !== 4 || first === 0 || first >= 224 || extra.length
      || parts.some(value => !/^(?:0|[1-9]\d{0,2})$/.test(value) || Number(value) > 255)
      || (port !== undefined && (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535))) {
      throw new Error('DNS 解析服务器须为 IPv4 单播地址，可附加端口，例如 1.1.1.1:53')
    }
  }
  if (new Set(values).size !== values.length) throw new Error('DNS 解析服务器不能重复')
  return values
}

/** HTTP-01 不提交上一次 DNS-01 编辑遗留的解析和记录设置。 */
export function validateOptions(draft: AcmeOptions, provider: Provider, resolverText: string): AcmeOptions {
  const chain = draft.preferred_chain
  if (chain && (chain.trim() !== chain || !/^[ -~]{1,128}$/.test(chain))) {
    throw new Error('首选证书链最多 128 个可见 ASCII 字符，首尾不能有空格')
  }
  if (draft.profile && !/^[\w.-]{1,64}$/.test(draft.profile)) {
    throw new Error('ACME 配置文件名限 1 至 64 个英文字母、数字、下划线、点或短横线')
  }
  const dns = provider !== 'http01'
  return {
    ...draft, preferred_chain: chain || null, profile: draft.profile || null,
    validity_hours: numberInRange(draft.validity_hours, 1, 8760, '证书有效期'),
    dns_resolvers: dns ? resolvers(resolverText) : [],
    dns_wait_seconds: dns ? numberInRange(draft.dns_wait_seconds, 1, 300, '等待时间') : null,
    dns_timeout_seconds: dns ? numberInRange(draft.dns_timeout_seconds, 1, 300, '超时时间') : null,
    dns_ttl_seconds: dns ? numberInRange(draft.dns_ttl_seconds, minimumTtl(provider), 86400, 'DNS 记录 TTL') : null,
    disable_cname: dns && draft.disable_cname,
  }
}
