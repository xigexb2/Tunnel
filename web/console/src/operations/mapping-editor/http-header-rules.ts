import type { HttpHeaderRule } from '../../generated/openapi'

const headerName = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/

export function validateHeaderRules(rules: HttpHeaderRule[] = []): HttpHeaderRule[] {
  const seen = new Set<string>()
  return rules.map(rule => {
    const name = rule.name.trim().toLowerCase()
    if (!headerName.test(name)) throw new Error('请为每条 HTTP 头规则填写有效的名称')
    if (seen.has(name)) throw new Error(`同一方向的 HTTP 头名称不能重复（${name}）`)
    seen.add(name)
    if (rule.source === 'fixed') return { name, source: rule.source, value: rule.value ?? '' }
    if (rule.source === 'request_header') {
      const value = rule.value?.trim().toLowerCase()
      if (!value || !headerName.test(value)) throw new Error(`请填写 ${name} 引用的原始请求头名称`)
      return { name, source: rule.source, value }
    }
    return { name, source: rule.source }
  })
}

export function restoreHeaderRules(
  rules: HttpHeaderRule[] = [], legacy: Record<string, string> = {}, host?: string | null,
): HttpHeaderRule[] {
  const combined = new Map<string, HttpHeaderRule>()
  if (host) combined.set('host', { name: 'host', source: 'fixed', value: host })
  for (const [name, value] of Object.entries(legacy)) {
    combined.set(name.toLowerCase(), { name, source: 'fixed', value })
  }
  for (const rule of rules) combined.set(rule.name.toLowerCase(), { ...rule })
  return [...combined.values()]
}
