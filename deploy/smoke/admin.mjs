import assert from 'node:assert/strict'
import { randomBytes, webcrypto } from 'node:crypto'
import { request as httpsRequest } from 'node:https'
import { setTimeout as delay } from 'node:timers/promises'

const encode = new TextEncoder()

export async function waitFor(check, description, waitMs = 60_000) {
  const until = Date.now() + waitMs
  do {
    const value = await check()
    if (value) return value
    await delay(350)
  } while (Date.now() < until)
  throw new Error(description)
}

export function ok(result, action) {
  assert.equal(result.status, 200, action + '，HTTP ' + result.status)
  return result.data
}

export function mappingGrant(path, device) {
  return '/mapping-visitors/' + encodeURIComponent(path) + '/' + encodeURIComponent(device)
}

function requestTls(url, { body, ...options }, ca) {
  return new Promise((resolve, reject) => {
    const request = httpsRequest(url, { ...options, ca }, async response => {
      try {
        const chunks = []
        for await (const chunk of response) chunks.push(chunk)
        resolve(new Response(chunks.length ? Buffer.concat(chunks) : null, {
          status: response.statusCode, headers: response.headers,
        }))
      } catch (error) {
        reject(error)
      }
    })
    request.on('error', reject)
    request.end(body)
  })
}

export function admin(origin, ca) {
  let cookie
  async function raw(path, method = 'GET', body) {
    const headers = { 'x-xigexb-request': '1', 'content-type': 'application/json' }
    if (cookie) headers.cookie = cookie
    const payload = JSON.stringify(body)
    if (payload !== undefined) headers['content-length'] = String(Buffer.byteLength(payload))
    const url = origin + path
    const options = { method, headers, body: payload, signal: AbortSignal.timeout(30_000) }
    const response = ca ? await requestTls(url, options, ca) : await fetch(url, options)
    const mediaType = response.headers.get('content-type')?.split(';')[0]
    const archive = ['application/zip', 'application/gzip'].includes(mediaType)
    const data = archive
      ? Buffer.from(await response.arrayBuffer())
      : await response.json().catch(() => null)
    return { status: response.status, data, cookie: response.headers.get('set-cookie') }
  }

  const request = (path, method, body) => raw('/api/v1' + path, method, body)

  async function credential(path, value) {
    const { id, public_key } = ok(await request('/credential-challenges', 'POST', { path }), '申请凭据挑战')
    const algorithm = { name: 'ECDH', namedCurve: 'P-256' }
    const crypto = webcrypto.subtle
    const server = await crypto.importKey('raw', Buffer.from(public_key, 'base64url'), algorithm, false, [])
    const pair = await crypto.generateKey(algorithm, true, ['deriveBits'])
    const raw = await crypto.deriveBits({ name: 'ECDH', public: server }, pair.privateKey, 256)
    const material = await crypto.importKey('raw', raw, 'HKDF', false, ['deriveKey'])
    const key = await crypto.deriveKey({
      name: 'HKDF', hash: 'SHA-256', salt: encode.encode(id), info: encode.encode('xigexb-console-credentials-v1'),
    }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt'])
    const nonce = randomBytes(12)
    const ciphertext = await crypto.encrypt({
      name: 'AES-GCM', iv: nonce, additionalData: encode.encode(path), tagLength: 128,
    }, key, encode.encode(JSON.stringify(value)))
    return request(path, 'POST', {
      challenge_id: id, nonce: nonce.toString('base64url'), ciphertext: Buffer.from(ciphertext).toString('base64url'),
      public_key: Buffer.from(await crypto.exportKey('raw', pair.publicKey)).toString('base64url'),
    })
  }

  async function login(password, factor = {}) {
    cookie = undefined
    const result = await credential('/login', { username: 'admin', password, ...factor })
    ok(result, '登录测试管理 API')
    assert(result.cookie?.includes('xigexb_session='), '接收管理会话')
    cookie = result.cookie.split(';')[0]
  }

  async function p2p(path) {
    const rows = ok(await request('/proxy-diagnostics'), '读取 XTCP 诊断')
    return rows.find(row => row.path === path)?.p2p
  }

  async function archive(path) {
    const bytes = ok(await request(path), '下载归档')
    assert(Buffer.isBuffer(bytes), '管理 API 应返回归档内容')
    return bytes
  }

  return { request, raw, credential, login, p2p, archive }
}
