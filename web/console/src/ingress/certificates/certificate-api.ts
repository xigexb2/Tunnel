import { api } from '../../api'
import { dnsProviders } from '../domains/certificate-renewal-api'

export type PublicCertificateSource = 'manual' | 'acme'
export type PublicCertificateStatus = 'missing' | 'valid' | 'expiring' | 'expired' | 'running' | 'failed'

export type PublicCertificate = {
  id: string
  name: string
  owner: string
  source: PublicCertificateSource
  status: PublicCertificateStatus
  algorithm?: string | null
  fingerprint?: string | null
  expires_at?: number | null
  /** 证书资源是否允许被新域名关联，禁用不会影响已有域名。 */
  enabled: boolean
  revision?: number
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
export type CertificateIssuanceConfig = {
  provider: CertificateIssuanceProvider
  enabled: boolean
  email: string
  dns_provider?: keyof typeof dnsProviders
  credentials?: Record<string, string>
  credentials_configured?: boolean
  revision: number
}
export type CertificateIssuanceView = { config: CertificateIssuanceConfig | null }

type CertificateList = { items: PublicCertificate[] }
const path = '/public-certificates'

export const getPublicCertificates = (signal?: AbortSignal) =>
  api<CertificateList>(path, 'GET', undefined, signal)

export const savePublicCertificate = (input: PublicCertificateWrite, signal?: AbortSignal) =>
  api<PublicCertificate>(path, 'POST', input, signal)

export const updatePublicCertificate = (
  id: string, input: PublicCertificateWrite, revision: number | undefined, signal?: AbortSignal,
) => api<PublicCertificate>(`${path}/${encodeURIComponent(id)}`, 'PUT', { ...input, revision }, signal)

export const removePublicCertificates = (ids: string[], signal?: AbortSignal) =>
  api<PublicCertificateDeleteResult>(`${path}/delete`, 'POST', { ids }, signal)

const issuancePath = (id: string) => `${path}/${encodeURIComponent(id)}/issuance`

export const getCertificateIssuance = (id: string, signal?: AbortSignal) =>
  api<CertificateIssuanceView>(issuancePath(id), 'GET', undefined, signal)

export const saveCertificateIssuance = (
  id: string, input: Omit<CertificateIssuanceConfig, 'revision'> & { revision: number }, signal?: AbortSignal,
) => api<CertificateIssuanceView>(issuancePath(id), 'PUT', input, signal)
