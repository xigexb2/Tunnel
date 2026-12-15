export type Transport = 'tcp' | 'udp' | 'mixed'
export type HealthCheck = {
  kind: 'tcp' | 'udp' | 'tls' | 'http' | 'https' | 'ws' | 'wss'
  interval_seconds: number
  timeout_seconds: number
  failure_threshold: number
  recovery_threshold?: number
  max_latency_ms?: number | null
  method?: 'GET' | 'HEAD' | null
  body_contains?: string | null
  body_not_contains?: string | null
  path?: string
  headers?: Record<string, string>
  expected_statuses?: number[]
  server_name?: string | null
  udp_payload_hex?: string
  udp_expect_hex?: string
}

export type HealthDraft = {
  kind: HealthCheck['kind'] | 'off'
  interval: number | null
  timeout: number | null
  threshold: number | null
  recovery: number | null
  maxLatency: number | null
  method: 'GET' | 'HEAD'
  contains: string
  excludes: string
  path: string
  headers: string
  statuses: string
  serverName: string
  payload: string
  expected: string
}

export function createHealthDraft(check?: HealthCheck | null): HealthDraft {
  return {
    kind: check?.kind ?? 'off',
    interval: check?.interval_seconds ?? 10,
    timeout: check?.timeout_seconds ?? 3,
    threshold: check?.failure_threshold ?? 3,
    recovery: check?.recovery_threshold ?? 1,
    maxLatency: check?.max_latency_ms ?? null,
    method: check?.method ?? 'GET',
    contains: check?.body_contains ?? '',
    excludes: check?.body_not_contains ?? '',
    path: check?.path || '/',
    headers: headerLines(check?.headers),
    statuses: check?.expected_statuses?.join(', ') ?? '',
    serverName: check?.server_name ?? '',
    payload: check?.udp_payload_hex ?? '',
    expected: check?.udp_expect_hex ?? '',
  }
}

export const secureCheck = (kind: HealthDraft['kind']) => kind === 'https' || kind === 'tls' || kind === 'wss'
export const httpCheck = (kind: HealthDraft['kind']) => kind === 'http' || kind === 'https'
export const websocketCheck = (kind: HealthDraft['kind']) => kind === 'ws' || kind === 'wss'
const encoder = new TextEncoder()
const blockedHeaders = new Set([
  'connection', 'keep-alive', 'proxy-connection', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'content-length', 'expect', 'host', 'forwarded',
  'x-real-ip', 'authorization',
])

function headerLines(headers?: Record<string, string>) {
  return Object.entries(headers ?? {}).map(([name, value]) => `${name}: ${value}`).join('\n')
}

function parseHeaders(raw: string) {
  const headers: Record<string, string> = Object.create(null)
  let count = 0
  let totalBytes = 0
  for (const [index, line] of raw.split('\n').entries()) {
    if (!line.trim()) continue
    const split = line.indexOf(':')
    const name = split < 0 ? '' : line.slice(0, split).trim().toLowerCase()
    if (!/^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/i.test(name)) {
      throw new Error(`请按“名称: 值”的格式填写第 ${index + 1} 行检查请求头`)
    }
    if (blockedHeaders.has(name) || /^(?:x-forwarded-|x-tunnel-hook-|sec-websocket-)/.test(name)) {
      throw new Error(`不能在健康检查中设置请求头 ${name}`)
    }
    if (Object.hasOwn(headers, name)) throw new Error(`请删除重复的检查请求头 ${name}`)
    count += 1
    if (count > 24) throw new Error('检查请求头最多添加 24 个')
    const value = line.slice(split + 1).trim()
    const bytes = encoder.encode(value).length
    if (bytes > 1024 || /[\x00-\x08\x0a-\x1f\x7f]/.test(value)) {
      throw new Error(`请检查请求头 ${name} 的值，最多 1024 字节且不能含有换行等控制字符`)
    }
    totalBytes += name.length + bytes
    if (totalBytes > 8192) throw new Error('请将检查请求头的总长度缩短至 8192 字节以内')
    headers[name] = value
  }
  return headers
}

function statusCodes(input: string) {
  if (!input.trim()) return []
  const items = input.trim().split(/[\s,，]+/)
  if (items.length > 32 || items.some(value => !/^[1-5]\d{2}$/.test(value))) {
    throw new Error('请填写最多 32 个 100 至 599 的 HTTP 状态码，用逗号或空格分隔')
  }
  const codes = items.map(Number)
  if (new Set(codes).size !== codes.length) throw new Error('正常状态码不能重复')
  return codes.sort((a, b) => a - b)
}

function hexBytes(value: string, field: string) {
  const hex = value.replace(/\s/g, '').toLowerCase()
  if (hex.length > 2048 || hex.length % 2 || /[^a-f0-9]/.test(hex)) {
    throw new Error(field + '须为偶数位十六进制，最多 1024 字节')
  }
  return hex
}

function applyAdvanced(check: HealthCheck, draft: HealthDraft) {
  const { recovery, maxLatency, method, contains, excludes } = draft
  if (recovery == null || !Number.isInteger(recovery) || recovery < 1 || recovery > 20) {
    throw new Error('连续成功恢复阈值须为 1 至 20 的整数')
  }
  if (recovery !== 1) check.recovery_threshold = recovery
  if (maxLatency != null) {
    if (!Number.isInteger(maxLatency) || maxLatency < 1 || maxLatency > check.timeout_seconds * 1000) {
      throw new Error('响应耗时上限须为正整数毫秒，且不超过检查超时')
    }
    check.max_latency_ms = maxLatency
  }
  if (!httpCheck(check.kind)) return
  if (method === 'HEAD') {
    check.method = 'HEAD'
    return
  }
  if (!contains && !excludes) return
  for (const text of [contains, excludes]) {
    if (text && (!text.trim() || encoder.encode(text).length > 256)) {
      throw new Error('检查正文条件不能仅含空白字符，每项最多 256 个 UTF-8 字节')
    }
  }
  if (excludes && contains.includes(excludes)) throw new Error('必含文本不能包含禁止出现的文本')
  if (check.headers?.['accept-encoding'] != null) throw new Error('检查正文时请移除自定义的 Accept-Encoding 请求头')
  if (contains) check.body_contains = contains
  if (excludes) check.body_not_contains = excludes
}

export function healthSettings(draft: HealthDraft, transport: Transport = 'tcp'): HealthCheck | null {
  const { kind, interval, timeout, threshold } = draft
  if (kind === 'off') return null
  if (transport === 'mixed') throw new Error('同一路径的目标须全部为 TCP 或全部为 UDP 才能开启健康检查')
  if ((kind === 'udp') !== (transport === 'udp')) throw new Error('请选择与目标协议一致的健康检查方式')
  if (interval == null || !Number.isInteger(interval) || interval < 1 || interval > 3600) {
    throw new Error('请输入 1 至 3600 秒的健康检查间隔')
  }
  if (timeout == null || !Number.isInteger(timeout) || timeout < 1 || timeout > 30) {
    throw new Error('请输入 1 至 30 秒的健康检查超时')
  }
  if (timeout > interval) throw new Error('请将健康检查超时设为不超过检查间隔')
  if (threshold == null || !Number.isInteger(threshold) || threshold < 1 || threshold > 20) {
    throw new Error('请输入 1 至 20 次的连续失败阈值')
  }
  const check: HealthCheck = { kind, interval_seconds: interval, timeout_seconds: timeout, failure_threshold: threshold }
  if (kind === 'udp') {
    check.udp_payload_hex = hexBytes(draft.payload, '发送报文')
    check.udp_expect_hex = hexBytes(draft.expected, '预期回包')
  }
  if (secureCheck(kind) && draft.serverName.trim()) {
    const name = draft.serverName.trim().toLowerCase()
    if (name.length > 253 || /^\d+$/.test(name.split('.').at(-1) ?? '')
      || !name.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) {
      throw new Error('健康检查的证书域名须为有效的 DNS 名称，请勿填写 IP、通配符或端口')
    }
    check.server_name = name
  }
  if (httpCheck(kind) || websocketCheck(kind)) {
    const path = draft.path.trim() || '/'
    if (!path.startsWith('/') || path.startsWith('//') || /[^\x21-\x7e]|[\\#]/.test(path) || path.length > 512) {
      throw new Error('请输入以 / 开头的健康检查路径，例如 /health，或留空使用 /')
    }
    check.path = path
    check.headers = parseHeaders(draft.headers)
    if (httpCheck(kind)) check.expected_statuses = statusCodes(draft.statuses)
  }
  applyAdvanced(check, draft)
  return check
}

// 仅比较参与提交的字段，输入尚未合法时仍保留关闭前的未保存提醒。
export function healthDraftKey(draft: HealthDraft): unknown {
  try {
    const check = healthSettings(draft, draft.kind === 'udp' ? 'udp' : 'tcp')
    return check?.headers ? { ...check, headers: Object.entries(check.headers).sort() } : check
  } catch {
    return { ...draft }
  }
}
