import { api } from '../../api'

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
  domain_hosts: string[]
  revision?: number
}

export type PublicCertificateWrite = {
  name: string
  owner: string
  source: PublicCertificateSource
  domain_hosts: string[]
}
export type CertificateDeleteBlocker = { certificate_id: string; kind: string; resource: string }
export type PublicCertificateDeleteResult = {
  deleted: number
  blocked: Array<{ id: string; reason?: string; blockers?: CertificateDeleteBlocker[] }>
}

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
