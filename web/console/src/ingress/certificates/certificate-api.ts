import { api } from '../../api'
import type { DnsProvider } from '../domains/certificate-renewal-api'

export type PublicCertificateSource = 'manual' | 'acme'
export type PublicCertificateStatus = 'missing' | 'configured' | 'queued' | 'valid' | 'expiring' | 'expired' | 'running' | 'failed'

export type PublicCertificate = {
  id: string
  name: string
  owner: string
  source: PublicCertificateSource
  status: PublicCertificateStatus
  downloadable: boolean
  algorithm?: string | null
  fingerprint?: string | null
  expires_at?: number | null
  renewal_at?: number | null
  /** SSL证书是否允许被新域名关联，禁用不会影响已有域名。 */
  enabled: boolean
  revision: number
}

export type PublicCertificateWrite = {
  name: string
  owner: string
  source: PublicCertificateSource
  enabled: boolean
}
export type CertificateDeleteBlocker = { certificate_id: string; kind: string; resource: string }
export type PublicCertificateDeleteResult = {
  deleted: number
  blocked: Array<{ id: string; reason?: string; blockers?: CertificateDeleteBlocker[] }>
}

export type CertificateIssuanceProvider = 'dns01' | 'http01'
type CertificateIssuanceSettings = {
  /** 第一个域名为主域名，其余按签发顺序写入证书。 */
  domains: string[]
  provider: CertificateIssuanceProvider
  enabled: boolean
  email: string
  renew_before_days: number
  dns_provider?: DnsProvider | null
  revision: number
}
export type CertificateIssuanceConfig = CertificateIssuanceSettings & {
  credentials_configured: boolean
  credential_id?: string | null
  status: 'idle' | 'changed' | 'scheduled' | 'running' | 'failed' | 'succeeded' | 'exhausted'
  last_attempt_at?: number | null
  manual_retry_at?: number | null
  next_attempt_at?: number | null
  renewal_at?: number | null
  last_error?: string | null
}
export type CertificateIssuanceWrite = CertificateIssuanceSettings & {
  credential_id?: string
}
export type CertificateIssuanceView = { config: CertificateIssuanceConfig | null }

type CertificateList = { items: PublicCertificate[] }
const path = '/public-certificates'

export const getPublicCertificates = (signal?: AbortSignal) =>
  api<CertificateList>(path, 'GET', undefined, signal)

export const savePublicCertificate = (input: PublicCertificateWrite, signal?: AbortSignal) =>
  api<PublicCertificate>(path, 'POST', input, signal)

// 更新接口不接收证书归属，显式列出允许写入的字段。
export const updatePublicCertificate = (
  id: string, { name, source, enabled }: Omit<PublicCertificateWrite, 'owner'>, revision: number, signal?: AbortSignal,
) => api<PublicCertificate>(`${path}/${encodeURIComponent(id)}`, 'PUT', { name, source, enabled, revision }, signal)

export const removePublicCertificates = (ids: string[], signal?: AbortSignal) =>
  api<PublicCertificateDeleteResult>(`${path}/delete`, 'POST', { ids }, signal)

const issuancePath = (id: string) => `${path}/${encodeURIComponent(id)}/issuance`
export const issuanceCredentialsPath = (id: string) => issuancePath(id) + '/credentials'

type DomainCoverage = { fingerprint: string; items: Array<{ domain: string; matched: boolean; exact: boolean }> }
export const verifyCertificateDomains = (id: string, domains: string[], signal: AbortSignal) =>
  api<DomainCoverage>(`${path}/${encodeURIComponent(id)}/verify-domains`, 'POST', { domains }, signal)

export const getCertificateIssuance = (id: string, signal?: AbortSignal) =>
  api<CertificateIssuanceView>(issuancePath(id), 'GET', undefined, signal)

export const saveCertificateIssuance = (
  id: string, input: CertificateIssuanceWrite, signal?: AbortSignal,
) => api<CertificateIssuanceView>(issuancePath(id), 'PUT', input, signal)

export const runCertificateIssuance = (id: string, revision: number, signal?: AbortSignal) =>
  api<CertificateIssuanceView>(issuancePath(id) + '/run', 'POST', { revision }, signal)
