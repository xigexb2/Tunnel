import { api } from '../../api'

export type LoginSecurityPolicy = {
  revision: string
  captcha_after_failures: number
  lock_after_failures: number
  ip_lock_seconds: number
  max_ip_locks: number
  password_min_bytes: number
  password_max_bytes: number
  require_uppercase: boolean
  require_lowercase: boolean
  require_digit: boolean
  require_symbol: boolean
}

export type LoginBan = { ip: string; locked_at: number; expires_at: number }
export type LoginAttempt = { ip: string; failures: number; last_failed_at: number; expires_at: number }
export type RecordType = 'attempts' | 'bans'
export type SecurityPage = { items: (LoginAttempt | LoginBan)[]; total: number; page: number; page_size: number }

const root = '/login-security'
const recordPath = (type: RecordType, ip?: string) => `${root}/${type}${ip ? '/' + encodeURIComponent(ip) : ''}`

export function listLoginRecords(type: RecordType, keyword: string, page: number, size: number, signal: AbortSignal) {
  const query = new URLSearchParams({ page: String(page), page_size: String(size) })
  if (keyword) query.set('keyword', keyword)
  return api<SecurityPage>(`${recordPath(type)}?${query}`, 'GET', undefined, signal)
}

export const clearLoginRecords = (type: RecordType, ip: string | undefined, signal: AbortSignal) =>
  api(recordPath(type, ip), 'DELETE', undefined, signal)

export const saveLoginBan = (ip: string, duration_seconds: number, signal: AbortSignal) =>
  api(recordPath('bans', ip), 'PUT', { duration_seconds }, signal)

export const getLoginPolicy = (signal: AbortSignal) =>
  api<LoginSecurityPolicy>(`${root}/policy`, 'GET', undefined, signal)

export function updateLoginPolicy({ revision, ...policy }: LoginSecurityPolicy, signal: AbortSignal) {
  return api<LoginSecurityPolicy>(`${root}/policy`, 'PATCH', { ...policy, expected_revision: revision }, signal)
}
