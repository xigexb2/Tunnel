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

export async function credentialApi<T>(
  path: string, method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', data: object,
  requestSignal?: AbortSignal, timeoutMs?: number,
) {
  const { envelope, signal } = await credentialRequest(path, data, requestSignal)
  return api<T>(path, method, envelope, signal, timeoutMs)
}

export async function credentialAttachment(path: string, data: object, requestSignal: AbortSignal) {
  const { envelope, signal } = await credentialRequest(path, data, requestSignal)
  return apiAttachment(path, 'POST', envelope, signal)
}

async function credentialRequest(path: string, data: object, requestSignal?: AbortSignal) {
  const browserCrypto = globalThis.crypto
  if (typeof browserCrypto?.getRandomValues !== 'function') throw new Error('当前浏览器无法生成安全随机数。')
  const project = projectRequest()
  const signal = requestSignal ? AbortSignal.any([requestSignal, project.signal]) : project.signal
  const { id, public_key } = await api<CredentialChallenge>('/credential-challenges', 'POST', { path }, signal)
  signal.throwIfAborted()
  const serverPublicKey = fromBase64Url(public_key)
  const salt = encoder.encode(id)
  // 将请求路径纳入认证数据，确保密文只能提交给申请挑战的接口。
  const requestPath = encoder.encode(path)
  const nonce = browserCrypto.getRandomValues(new Uint8Array(12))
  const payload = encoder.encode(JSON.stringify(data))
  try {
    const { publicKey, ciphertext } = browserCrypto.subtle
      ? await encryptWithWebCrypto(browserCrypto.subtle, serverPublicKey, salt, nonce, requestPath, payload)
      : await (await import('./credential-compat')).encryptCredential(serverPublicKey, salt, protocol, nonce, requestPath, payload)
    signal.throwIfAborted()
    const envelope: CredentialEnvelope = {
      challenge_id: id,
      public_key: toBase64Url(publicKey),
      nonce: toBase64Url(nonce),
      ciphertext: toBase64Url(ciphertext),
    }
    return { envelope, signal }
  } finally {
    payload.fill(0)
  }
}

async function encryptWithWebCrypto(
  subtle: SubtleCrypto,
  serverPublicKey: Uint8Array<ArrayBuffer>,
  salt: Uint8Array<ArrayBuffer>,
  nonce: Uint8Array<ArrayBuffer>,
  requestPath: Uint8Array<ArrayBuffer>,
  payload: Uint8Array<ArrayBuffer>,
) {
  const serverKey = await subtle.importKey('raw', serverPublicKey, curve, false, [])
  const clientKey = await subtle.generateKey(curve, false, ['deriveBits'])
  const secret = await subtle.deriveBits({ name: 'ECDH', public: serverKey }, clientKey.privateKey, 256)
  const keyMaterial = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey'])
    .finally(() => new Uint8Array(secret).fill(0))
  const key = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: protocol },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  )
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: requestPath, tagLength: 128 }, key, payload)
  return { publicKey: await subtle.exportKey('raw', clientKey.publicKey), ciphertext }
}
