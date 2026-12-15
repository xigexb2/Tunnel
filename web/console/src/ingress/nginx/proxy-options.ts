import type { WebProxy } from '../public-api'

export const timeoutFields = [
  { key: 'connect_timeout_ms', label: '连接超时' },
  { key: 'read_timeout_ms', label: '读取超时' },
  { key: 'send_timeout_ms', label: '发送超时' },
] as const

export const hostModes = {
  original: '原始 Host（含端口）',
  domain: '业务域名（不含端口）',
  proxy: '上游主机和端口',
} as const

const reserved = new Set([
  'connection', 'keep-alive', 'proxy-connection', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'content-length', 'expect', 'host', 'forwarded', 'x-real-ip',
])

function headers(raw: string[] | undefined, label: string) {
  const names = new Set<string>()
  for (const item of raw ?? []) {
    const name = item.trim().toLowerCase()
    if (!name) continue
    if (!/^[!#$%&'*+.^_\x60|~0-9a-z-]{1,64}$/.test(name)) throw new Error(label + '须为有效的 HTTP 头名称，最多 64 字节')
    if (reserved.has(name) || /^(?:x-forwarded-|sec-websocket-|x-tunnel-hook-)/.test(name)) {
      throw new Error(name + ' 由网关或协议管理，不能移除')
    }
    if (names.has(name)) throw new Error(label + '中重复填写了 ' + name)
    names.add(name)
  }
  if (names.size > 24) throw new Error(label + '最多填写 24 个名称')
  return names.size ? [...names] : undefined
}

// 仅提交用户明确设置的值。请求体限制 0 表示不限，重定向目标允许使用空串删除前缀。
export function validateProxy(draft?: WebProxy): WebProxy | undefined {
  if (!draft) return
  const output: WebProxy = {}
  for (const { key, label } of timeoutFields) {
    const value = draft[key]
    if (value == null) continue
    if (!Number.isInteger(value) || value < 100 || value > 86_400_000) {
      throw new Error(label + '须为 100 至 86400000 毫秒的整数')
    }
    output[key] = value
  }
  const size = draft.client_max_body_size
  if (size != null) {
    if (!Number.isSafeInteger(size) || size < 0) throw new Error('请求体上限须为非负整数字节数')
    output.client_max_body_size = size
  }
  if (draft.host_mode) output.host_mode = draft.host_mode
  const sslName = draft.ssl_name?.trim().toLowerCase()
  if (sslName) {
    if (sslName.length > 253 || !/[a-z]/.test(sslName) || /(?:^|\.)[0-9]+$/.test(sslName)
      || !sslName.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
      throw new Error('上游证书域名须为有效域名，不能包含端口、通配符或 IP 地址')
    }
    output.ssl_name = sslName
  }
  const hide = headers(draft.hide_headers, '隐藏响应头')
  const clear = headers(draft.clear_request_headers, '清除请求头')
  if (hide) output.hide_headers = hide
  if (clear) output.clear_request_headers = clear
  if (draft.redirect) {
    const { from, to } = draft.redirect
    if (!from.trim()) throw new Error('请填写重定向的原始前缀')
    if (/\p{Cc}/u.test(from + to)) throw new Error('重定向前缀不能包含控制字符')
    output.redirect = { from, to }
  }
  return Object.keys(output).length ? output : undefined
}
