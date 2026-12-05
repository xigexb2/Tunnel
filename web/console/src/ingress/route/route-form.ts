import type { PublicHealthCheck } from '../public-api'

const encoder = new TextEncoder()

export function validBasicUsername(username: string) {
  return encoder.encode(username).length <= 128 && !/[:\p{Cc}]/u.test(username)
}

export function validRoutePath(path: string) {
  return path.length <= 128 && path.startsWith('/') && !path.includes('//')
    && path.split('/').every(part => /^[a-z0-9._~!$&'()*+,;=:@-]*$/i.test(part) && part !== '.' && part !== '..')
}

export function headerLines(headers?: Record<string, string>) {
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

type HealthDraft = {
  healthKind: 'off' | PublicHealthCheck['kind']
  healthInterval: number | null
  healthTimeout: number | null
  healthThreshold: number | null
  healthPath: string
  healthHeaders: string
}

export function healthDraftKey(draft: HealthDraft): unknown {
  try {
    const settings = healthSettings(draft)
    if (!settings?.headers) return settings
    return { ...settings, headers: Object.entries(settings.headers).sort() }
  } catch {
    const { healthKind, healthInterval, healthTimeout, healthThreshold, healthPath, healthHeaders } = draft
    return [healthKind, healthInterval, healthTimeout, healthThreshold,
      ...(healthKind === 'http' ? [healthPath.trim(), healthHeaders.trim()] : [])]
  }
}

export function healthSettings(draft: HealthDraft): PublicHealthCheck | null {
  const { healthKind, healthInterval, healthTimeout, healthThreshold } = draft
  if (healthKind === 'off') return null
  if (healthInterval == null || !Number.isInteger(healthInterval) || healthInterval < 1 || healthInterval > 3600) {
    throw new Error('请输入 1 至 3600 秒的健康检查间隔')
  }
  if (healthTimeout == null || !Number.isInteger(healthTimeout) || healthTimeout < 1 || healthTimeout > 30) {
    throw new Error('请输入 1 至 30 秒的健康检查超时')
  }
  if (healthTimeout > healthInterval) throw new Error('请将健康检查超时设为不超过检查间隔')
  if (healthThreshold == null || !Number.isInteger(healthThreshold) || healthThreshold < 1 || healthThreshold > 20) {
    throw new Error('请输入 1 至 20 次的连续失败阈值')
  }
  const check: PublicHealthCheck = {
    kind: healthKind, interval_seconds: healthInterval,
    timeout_seconds: healthTimeout, failure_threshold: healthThreshold,
  }
  if (healthKind === 'http') {
    const path = draft.healthPath.trim() || '/'
    if (!path.startsWith('/') || path.startsWith('//') || /[^\x21-\x7e]|[\\#]/.test(path) || path.length > 512) {
      throw new Error('请输入以 / 开头的健康检查路径，例如 /health，或留空使用 /')
    }
    check.path = path
    check.headers = parseHeaders(draft.healthHeaders)
  }
  return check
}
