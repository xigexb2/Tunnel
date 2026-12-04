import type { BrokerTlsIdentity } from './api'

export type TlsIdentityDraft = { mode: 'keep' | 'replace' | 'remove'; certificate: string; key: string }

export const certificateLimit = 32 * 1024
export const privateKeyLimit = 16 * 1024

export function newTlsIdentity(mode: TlsIdentityDraft['mode'] = 'keep'): TlsIdentityDraft {
  return { mode, certificate: '', key: '' }
}

export function brokerTlsIdentity(draft: TlsIdentityDraft, name: string): BrokerTlsIdentity | null | undefined {
  if (draft.mode === 'keep') return undefined
  if (draft.mode === 'remove') return null
  const certificate = draft.certificate.trim()
  const key = draft.key.trim()
  const encoder = new TextEncoder()
  if (!certificate.startsWith('-----BEGIN CERTIFICATE-----')) {
    throw new Error(`请填写${name}的 PEM 客户端证书`)
  }
  if (!/^-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(key)) {
    throw new Error(`请填写${name}的 PEM 客户端私钥`)
  }
  if (encoder.encode(certificate).byteLength > certificateLimit || encoder.encode(key).byteLength > privateKeyLimit) {
    throw new Error(`${name}的客户端证书最多 32 KiB，私钥最多 16 KiB`)
  }
  return { cert_pem: certificate, key_pem: key }
}
