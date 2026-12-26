/**
 * 全局默认机构和域名覆盖共用同一份 ACME 目录与账户绑定校验。
 * 创建时间：2026-12-15T18:15:35+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
type IssuerInfo = {
  label: string
  directory: string
  eab: 'none' | 'optional' | 'required'
  tenant?: string
}

const issuers = {
  letsencrypt: { label: "Let's Encrypt", directory: 'https://acme-v02.api.letsencrypt.org/directory', eab: 'none' },
  letsencrypt_staging: { label: "Let's Encrypt（测试）", directory: 'https://acme-staging-v02.api.letsencrypt.org/directory', eab: 'none' },
  actalis: { label: 'Actalis', directory: 'https://acme-api.actalis.com/acme/directory', eab: 'required' },
  digicert: { label: 'DigiCert', directory: 'https://acme.digicert.com/v2/acme/directory', eab: 'required', tenant: 'digicert.com' },
  globalsign: { label: 'GlobalSign', directory: 'https://emea.acme.atlas.globalsign.com/directory', eab: 'required', tenant: 'globalsign.com' },
  google: { label: 'Google Trust Services', directory: 'https://dv.acme-v02.api.pki.goog/directory', eab: 'required' },
  sectigo: { label: 'Sectigo', directory: 'https://acme.sectigo.com/v2/DV', eab: 'required', tenant: 'sectigo.com' },
  sslcom: { label: 'SSL.com', directory: 'https://acme.ssl.com/sslcom-dv-rsa', eab: 'required', tenant: 'ssl.com' },
  zerossl: { label: 'ZeroSSL', directory: 'https://acme.zerossl.com/v2/DV90', eab: 'optional' },
  litessl: { label: 'LiteSSL', directory: 'https://acme.litessl.com/acme/v2/directory', eab: 'required' },
  custom: { label: '自定义 ACME v2', directory: '', eab: 'optional' },
} satisfies Record<string, IssuerInfo>

export type AcmeIssuer = keyof typeof issuers
export type AcmeAuthority = {
  issuer: AcmeIssuer
  directory_url: string | null
  order_timeout_seconds: number
  /** 可选的系统代理，留空时直接访问 ACME 服务。 */
  proxy_id: string | null
}
export type AcmeEab = { kid: string; hmac: string }
export type AuthorityInput = { authority: AcmeAuthority; eab?: AcmeEab | null }
export type AuthorityDraft = {
  issuer: AcmeIssuer
  directory_url: string
  order_timeout_seconds: number | null
  proxy_id: string | null
  eab_mode: 'keep' | 'set' | 'omit'
  eab: AcmeEab
  original: AcmeAuthority
  eab_configured: boolean
}

export const issuerOptions = Object.entries(issuers).map(([value, info]) => ({ value, label: info.label }))
export const issuerInfo = (issuer: AcmeIssuer): IssuerInfo => issuers[issuer]

/** 服务端只返回是否已保存 EAB，编辑时不构造占位密钥。 */
export function authorityDraft(authority?: AcmeAuthority | null, eabConfigured = false): AuthorityDraft {
  const original: AcmeAuthority = authority
    ? { ...authority, proxy_id: authority.proxy_id ?? null }
    : { issuer: 'letsencrypt', directory_url: null, order_timeout_seconds: 420, proxy_id: null }
  return {
    issuer: original.issuer, directory_url: original.directory_url ?? '', order_timeout_seconds: original.order_timeout_seconds,
    proxy_id: original.proxy_id,
    eab_mode: eabConfigured ? 'keep' : issuerInfo(original.issuer).eab === 'required' ? 'set' : 'omit',
    eab: { kid: '', hmac: '' }, original: { ...original }, eab_configured: eabConfigured,
  }
}

/** 即便签发机构相同，切换租户目录也必须重新绑定。 */
export function canKeepEab(draft: AuthorityDraft) {
  return draft.eab_configured && draft.issuer === draft.original.issuer
    && (draft.directory_url.trim() || null) === draft.original.directory_url
}

/** 切换机构或目录即清除未提交凭据，避免发往其他租户。 */
export function changeDirectory(draft: AuthorityDraft, issuer: AcmeIssuer, directory = ''): AuthorityDraft {
  const next = { ...draft, issuer, directory_url: directory, eab: { kid: '', hmac: '' } }
  next.eab_mode = canKeepEab(next) ? 'keep' : issuerInfo(issuer).eab === 'required' ? 'set' : 'omit'
  return next
}

function directoryUrl(draft: AuthorityDraft, info: IssuerInfo) {
  const raw = draft.directory_url.trim()
  if (!raw) {
    if (draft.issuer === 'custom') throw new Error('请填写完整的 ACME v2 目录地址')
    return null
  }
  if (raw.length > 2048 || !/^https:\/\/[^/\\@?#\s]+(?:\/[^\\?#\s]*)?$/i.test(raw) || /[^\x21-\x7e]/.test(raw)) {
    throw new Error('目录地址须为 HTTPS，不能包含凭据、查询、片段或空白，最多 2048 字节')
  }
  let url: URL
  try { url = new URL(raw) } catch { throw new Error('请检查 ACME 目录地址格式') }
  const authority = raw.split('/')[2]
  const host = authority.replace(/:\d+$/, '').toLowerCase()
  if (host !== url.hostname || url.port === '0' || (!host.startsWith('[') && (host.length > 253
    || !host.split('.').every(part => /^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$/.test(part))))) {
    throw new Error('请检查 ACME 目录的主机和端口')
  }
  if (draft.issuer === 'custom' && host === 'acme.zerossl.com') throw new Error('请直接选择 ZeroSSL 签发机构')
  if (info.tenant) {
    if (url.port || !(url.hostname === info.tenant || url.hostname.endsWith('.' + info.tenant))) {
      throw new Error('请使用 ' + info.tenant + ' 的 HTTPS 租户目录，端口须为 443')
    }
  } else if (draft.issuer !== 'custom' && raw !== info.directory) throw new Error('该机构仅支持默认目录')
  return raw
}

/** 省略 EAB 表示沿用，显式 null 表示移除。切换机构后不发送旧凭据。 */
export function authorityInput(draft: AuthorityDraft): AuthorityInput {
  if (!Object.hasOwn(issuers, draft.issuer)) throw new Error('请选择有效的签发机构')
  const info = issuerInfo(draft.issuer)
  const directory_url = directoryUrl(draft, info)
  const seconds = draft.order_timeout_seconds
  if (seconds == null || !Number.isInteger(seconds) || seconds < 30 || seconds > 420) {
    throw new Error('签发超时须为 30 至 420 秒的整数')
  }
  const authority = {
    issuer: draft.issuer,
    directory_url,
    order_timeout_seconds: seconds,
    proxy_id: draft.proxy_id || null,
  }
  if (draft.eab_mode === 'keep' && canKeepEab(draft) && info.eab !== 'none') return { authority }
  if (draft.eab_mode !== 'set') {
    if (info.eab === 'required') throw new Error('该机构需要外部账户绑定，请填写 EAB 凭据')
    return draft.eab_configured ? { authority, eab: null } : { authority }
  }
  if (info.eab === 'none') throw new Error('该机构不支持外部账户绑定')
  const { kid, hmac } = draft.eab
  if (!/^[!-~]{1,256}$/.test(kid)) throw new Error('EAB 密钥标识须为 1 至 256 个无空格的可见 ASCII 字符')
  // 无填充 Base64URL 最后一组的未使用位必须为零，和服务端校验保持一致。
  if (!/^[A-Za-z0-9_-]{1,1024}$/.test(hmac) || hmac.length % 4 === 1
    || (hmac.length % 4 === 2 && !/[AQgw]$/.test(hmac))
    || (hmac.length % 4 === 3 && !/[AEIMQUYcgkosw048]$/.test(hmac))) {
    throw new Error('EAB HMAC 须为不带填充的 Base64URL 字符串，最多 1024 个字符')
  }
  return { authority, eab: { kid, hmac } }
}
