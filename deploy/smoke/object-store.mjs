import { randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import { listen, loopback } from './network.mjs'

// 只接收本次夹具的签名请求，全部对象保存在进程内存中。
export async function objectStore() {
  const bucket = 'restore-smoke'
  const access = randomBytes(12).toString('hex')
  const objects = new Map()
  const server = createServer(async (request, response) => {
    const path = request.url ?? ''
    const method = request.method
    const signingKey = request.headers.authorization?.startsWith(`AWS4-HMAC-SHA256 Credential=${access}/`)
    if (!signingKey || !path.startsWith(`/${bucket}/restore/`)) {
      request.resume()
      response.writeHead(403).end()
      return
    }
    if (method === 'PUT') {
      const chunks = []
      for await (const chunk of request) chunks.push(chunk)
      objects.set(path, Buffer.concat(chunks))
      response.writeHead(200, { etag: '"smoke-etag"' }).end()
      return
    }
    const body = objects.get(path)
    if ((method === 'GET' || method === 'HEAD') && body) {
      response.writeHead(200, {
        etag: '"smoke-etag"', 'content-length': body.length, 'last-modified': new Date().toUTCString(),
      }).end(method === 'GET' ? body : undefined)
      return
    }
    response.writeHead(404).end()
  })
  const endpoint = 'http://' + loopback(await listen(server))
  return {
    settings: { endpoint, region: 'us-east-1', bucket, prefix: 'restore', access_key_id: access,
      secret_access_key: randomBytes(24).toString('base64url'), path_style: true },
    get count() { return objects.size },
    close() {
      server.closeAllConnections()
      return new Promise(resolve => server.close(resolve))
    },
  }
}
