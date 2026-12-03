import { api, apiAttachment, projectRequest } from '../api'
import type { CredentialChallenge, CredentialEnvelope } from '../generated/openapi'

const encoder = new TextEncoder()
const protocol = encoder.encode('xigexb-console-credentials-v1')
const curve = { name: 'ECDH', namedCurve: 'P-256' }

function fromBase64Url(value: string) {
  const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'))
  return Uint8Array.from(binary, character => character.charCodeAt(0))
}

function toBase64Url(value: ArrayBuffer | Uint8Array) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value)
  const binary = Array.from(bytes, byte => String.fromCharCode(byte)).join('')
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export async function credentialApi<T>(path: string, method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', data: object, requestSignal?: AbortSignal) {
  const { envelope, signal } = await credentialRequest(path, data, requestSignal)
  return api<T>(path, method, envelope, signal)
}

export async function credentialAttachment(path: string, data: object, requestSignal: AbortSignal) {
  const { envelope, signal } = await credentialRequest(path, data, requestSignal)
  return apiAttachment(path, 'POST', envelope, signal)
}

async function credentialRequest(path: string, data: object, requestSignal?: AbortSignal) {
  const browserCrypto = globalThis.crypto
  const subtle = browserCrypto?.subtle
  if (!subtle) throw new Error('请通过 HTTPS 打开控制台，以使用浏览器的凭据加密功能。')
  const project = projectRequest()
  const signal = requestSignal ? AbortSignal.any([requestSignal, project.signal]) : project.signal
  const payload = encoder.encode(JSON.stringify(data))
  const { id, public_key } = await api<CredentialChallenge>('/credential-challenges', 'POST', { path }, signal)
  const serverKey = await subtle.importKey('raw', fromBase64Url(public_key), curve, false, [])
  const clientKey = await subtle.generateKey(curve, false, ['deriveBits'])
  const secret = await subtle.deriveBits({ name: 'ECDH', public: serverKey }, clientKey.privateKey, 256)
  const keyMaterial = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey'])
  const key = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: encoder.encode(id), info: protocol },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  )
  // 将请求路径纳入认证数据，确保密文只能提交给申请挑战的接口
  const nonce = browserCrypto.getRandomValues(new Uint8Array(12))
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: encoder.encode(path), tagLength: 128 }, key, payload)
  const envelope: CredentialEnvelope = {
    challenge_id: id,
    public_key: toBase64Url(await subtle.exportKey('raw', clientKey.publicKey)),
    nonce: toBase64Url(nonce),
    ciphertext: toBase64Url(ciphertext),
  }
  return { envelope, signal }
}
