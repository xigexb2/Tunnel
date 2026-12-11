import { randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import { listen, loopback } from './network.mjs'

const etag = '"smoke-etag"'
const xml = { 'content-type': 'application/xml' }
const entities = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }

async function requestBytes(request) {
  const chunks = []
  for await (const chunk of request) chunks.push(chunk)
  return Buffer.concat(chunks)
}

function deletePaths(body, bucketPath, prefix) {
  const contents = /^(?:<\?xml[^?]*\?>\s*)?<Delete(?: xmlns="http:\/\/s3\.amazonaws\.com\/doc\/2006-03-01\/")?>([\s\S]*)<\/Delete>$/u
    .exec(body.trim())?.[1]
  if (contents === undefined) return undefined
  const entries = /<Object>\s*<Key>([^<>]+)<\/Key>\s*<\/Object>/gu
  const keys = [...contents.matchAll(entries)].map(([, key]) => key)
  if (!keys.length || contents.replaceAll(entries, '').replace(/<Quiet>(true|false)<\/Quiet>/u, '').trim()) return undefined
  const paths = []
  for (const key of keys) {
    if (/&(?!amp;|lt;|gt;|quot;|apos;)/u.test(key)) return undefined
    const decoded = key.replace(/&(amp|lt|gt|quot|apos);/gu, (_, name) => entities[name])
    if (!decoded.startsWith(`${prefix}/`)) return undefined
    paths.push(`${bucketPath}/${decoded}`)
  }
  return paths
}

// 只接收本次夹具的签名请求，全部对象保存在进程内存中。
export async function objectStore({
  bucket = 'restore-smoke', prefix = 'restore', publish = (_response, complete) => complete(),
} = {}) {
  const access = randomBytes(12).toString('hex')
  const objects = new Map()
  const uploads = new Map()
  const bucketPath = `/${bucket}`
  const server = createServer(async (request, response) => {
    const { pathname, searchParams } = new URL(request.url, 'http://127.0.0.1')
    const path = decodeURIComponent(pathname)
    const method = request.method
    const signingKey = request.headers.authorization?.startsWith(`AWS4-HMAC-SHA256 Credential=${access}/`)
    if (!signingKey) {
      request.resume()
      response.writeHead(403).end()
      return
    }
    if (method === 'POST' && path === bucketPath && searchParams.has('delete')) {
      const paths = deletePaths((await requestBytes(request)).toString('utf8'), bucketPath, prefix)
      if (!paths) {
        response.writeHead(400, xml).end('<Error><Code>MalformedXML</Code></Error>')
        return
      }
      for (const item of paths) objects.delete(item)
      response.writeHead(200, xml).end('<DeleteResult/>')
      return
    }
    if (!path.startsWith(`${bucketPath}/${prefix}/`)) {
      request.resume()
      response.writeHead(403).end()
      return
    }
    if (method === 'POST' && searchParams.has('uploads')) {
      request.resume()
      const id = randomBytes(12).toString('hex')
      uploads.set(id, { path, parts: new Map() })
      response.writeHead(200, xml).end(`<InitiateMultipartUploadResult><UploadId>${id}</UploadId></InitiateMultipartUploadResult>`)
      return
    }
    const uploadId = searchParams.get('uploadId')
    if (uploadId !== null) {
      const upload = uploads.get(uploadId)
      if (!upload || upload.path !== path) {
        request.resume()
        response.writeHead(404).end()
        return
      }
      if (method === 'PUT' && searchParams.has('partNumber')) {
        upload.parts.set(Number(searchParams.get('partNumber')), await requestBytes(request))
        response.writeHead(200, { etag }).end()
        return
      }
      if (method === 'POST' && upload.parts.size > 0) {
        request.resume()
        // 分段到达顺序可以不同，只有完成上传后对象才可见。
        const parts = [...upload.parts].sort(([left], [right]) => left - right).map(([, bytes]) => bytes)
        publish(response, () => {
          uploads.delete(uploadId)
          objects.set(path, Buffer.concat(parts))
          response.writeHead(200, xml).end(`<CompleteMultipartUploadResult><ETag>${etag}</ETag></CompleteMultipartUploadResult>`)
        })
        return
      }
      if (method === 'DELETE') {
        uploads.delete(uploadId)
        response.writeHead(204).end()
        return
      }
    } else if (method === 'PUT') {
      const bytes = await requestBytes(request)
      publish(response, () => {
        objects.set(path, bytes)
        response.writeHead(200, { etag }).end()
      })
      return
    } else if (method === 'DELETE') {
      objects.delete(path)
      response.writeHead(204).end()
      return
    }
    const body = objects.get(path)
    if ((method === 'GET' || method === 'HEAD') && body) {
      response.writeHead(200, {
        etag, 'content-length': body.length, 'last-modified': new Date().toUTCString(),
      }).end(method === 'GET' ? body : undefined)
      return
    }
    response.writeHead(404).end()
  })
  const endpoint = 'http://' + loopback(await listen(server))
  return {
    settings: { endpoint, region: 'us-east-1', bucket, prefix, access_key_id: access,
      secret_access_key: randomBytes(24).toString('base64url'), path_style: true },
    get count() { return objects.size },
    close() {
      server.closeAllConnections()
      return new Promise(resolve => server.close(resolve))
    },
  }
}
