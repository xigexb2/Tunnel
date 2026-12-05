import { api } from '../../api'

export type LoginBanRule = {
  id: string
  source: string
  locked_at: number
  expires_at: number | null
}

export type LoginBanRuleInput = { source: string } & ({ permanent: true } | { duration_seconds: number })

export type LoginBanRulesPage = { items: LoginBanRule[]; total: number; page: number; page_size: number }

export type LoginBanRuleMatch = { ip: string; matches: LoginBanRule[] }

const root = '/login-security/ban-rules'

export function listBanRules(keyword: string, page: number, size: number, signal: AbortSignal) {
  const query = new URLSearchParams({ page: String(page), page_size: String(size) })
  if (keyword) query.set('keyword', keyword)
  return api<LoginBanRulesPage>(root + '?' + query, 'GET', undefined, signal)
}

export function testBanRules(ip: string, signal: AbortSignal) {
  const query = new URLSearchParams({ ip })
  return api<LoginBanRuleMatch>(root + '/test?' + query, 'GET', undefined, signal)
}

export const saveBanRule = (id: string | undefined, rule: LoginBanRuleInput, signal: AbortSignal) =>
  api<LoginBanRule>(id ? root + '/' + encodeURIComponent(id) : root, id ? 'PUT' : 'POST', rule, signal)

export const removeBanRule = (id: string, signal: AbortSignal) =>
  api(root + '/' + encodeURIComponent(id), 'DELETE', undefined, signal)
