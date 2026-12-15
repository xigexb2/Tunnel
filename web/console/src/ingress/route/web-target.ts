import { targetHost, validPort } from '../../operations/mapping-editor/mapping-target'
import { validRoutePath } from './route-form'

export const websocketOnly = (value: string) => /^wss?:\/\//i.test(value.trim())

export function publicWebEndpoints(host: string, port: number | undefined, path: string, tls: boolean, target: string) {
  const prefix = path.trim() || '/'
  if (!host || !validPort(port) || !validRoutePath(prefix)) return []
  const address = host + (port === (tls ? 443 : 80) ? '' : ':' + port) + prefix
  const protocols = websocketOnly(target) ? ['ws'] : ['http', 'ws']
  return protocols.map(protocol => protocol + (tls ? 's://' : '://') + address)
}

// URL 对象会自动补上根路径并合并点段。保留原始路径才能区分透传和前缀替换。
export function parseWebTarget(input: string) {
  const raw = input.trim()
  if (!raw) throw new Error('请填写上游 URL 或地址和端口')
  if (raw.length > 512) throw new Error('上游地址最多 512 字节')
  if (/[?#]/.test(raw)) throw new Error('上游地址不能包含查询参数或片段，请通过访问请求传入查询参数')
  const parts = /^(?:(https?|wss?):\/\/)?([^/:\s@]+)(?::(\d+))?(\/.*)?$/i.exec(raw)
  if (!parts?.[2]) throw new Error('请填写 HTTP、HTTPS、WS、WSS 地址或主机和端口，地址中不能包含账号密码')
  const scheme = parts[1]?.toLowerCase()
  const path = parts[4] ?? ''
  if (!scheme && (path || !parts[3])) throw new Error('请补全上游协议，例如 https://app.internal，或填写主机和端口')
  if (path && !validRoutePath(path)) {
    throw new Error('上游路径须为 128 字节以内的合法路径，不能包含编码字符、连续斜杠或点段')
  }
  let host: string
  try {
    host = targetHost(parts[2]).replace(/\.$/, '').toLowerCase()
  } catch {
    throw new Error('上游主机须为有效的 IPv4 地址或域名')
  }
  const secure = scheme === 'https' || scheme === 'wss'
  const defaultPort = secure ? 443 : 80
  const port = parts[3] ? Number(parts[3]) : defaultPort
  if (!validPort(port)) throw new Error('上游端口须为 1 至 65535 的整数')
  const authority = scheme && port === defaultPort ? host : host + ':' + port
  const value = scheme ? scheme + '://' + authority + path : authority
  return { value, scheme, secure, authority, path, port }
}
