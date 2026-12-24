// WAF 规则表单与 SecLang 文本之间的受控转换。

export type WafRuleForm = {
  phase: number
  variable: string
  operator: string
  value: string
  action: 'deny' | 'pass' | 'log'
  status: number
  message: string
}

export const defaultWafRuleForm = (): WafRuleForm => ({
  phase: 2,
  variable: 'REQUEST_URI',
  operator: '@contains',
  value: '/admin',
  action: 'deny',
  status: 403,
  message: 'Tunnel WAF 规则命中',
})

export const wafRuleVariables = [
  { label: '请求路径', value: 'REQUEST_URI' },
  { label: '请求参数', value: 'ARGS' },
  { label: '请求体', value: 'REQUEST_BODY' },
  { label: '用户代理', value: 'REQUEST_HEADERS:User-Agent' },
  { label: '来源地址', value: 'REMOTE_ADDR' },
  { label: '响应状态', value: 'RESPONSE_STATUS' },
]

export const wafRuleOperators = [
  { label: '包含文本', value: '@contains' },
  { label: '完全相等', value: '@streq' },
  { label: '正则匹配', value: '@rx' },
  { label: '大于等于', value: '@ge' },
  { label: '小于等于', value: '@le' },
]

export const wafRuleActions = [
  { label: '阻断', value: 'deny' },
  { label: '放行', value: 'pass' },
  { label: '仅记录', value: 'log' },
]

function escapeQuoted(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('\r', ' ').replaceAll('\n', ' ')
}

function escapeAction(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll("'", "\\'").replaceAll('\r', ' ').replaceAll('\n', ' ')
}

function numericId(ruleId: string): number {
  let hash = 2166136261
  for (const byte of new TextEncoder().encode(ruleId)) {
    hash ^= byte
    hash = Math.imul(hash, 16777619)
  }
  return 1_000_000 + (hash >>> 0) % 8_000_000
}

/** 根据表单生成可直接提交服务端编译的 SecLang。 */
export function buildWafRuleSecLang(ruleId: string, form: WafRuleForm): string {
  const phase = Math.min(5, Math.max(1, Math.trunc(form.phase || 2)))
  const status = Math.min(599, Math.max(100, Math.trunc(form.status || 403)))
  const value = escapeQuoted(form.value.trim())
  const variable = form.variable.trim() || 'REQUEST_URI'
  const operator = form.operator.trim() || '@contains'
  const actions = [`id:${numericId(ruleId)}`, `phase:${phase}`, form.action || 'deny']
  if (form.action === 'deny') actions.push(`status:${status}`)
  if (form.message.trim()) actions.push(`msg:'${escapeAction(form.message.trim())}'`)
  return `SecRule ${variable} "${operator} ${value}" "${actions.join(',')}"`
}

function readQuotedText(text: string, start: number): { value: string; next: number } | undefined {
  if (text[start] !== '"') return undefined
  let value = ''
  let escaped = false
  for (let index = start + 1; index < text.length; index += 1) {
    const character = text[index]
    if (escaped) {
      value += `\\${character}`
      escaped = false
    } else if (character === '\\') {
      escaped = true
    } else if (character === '"') {
      return { value, next: index + 1 }
    } else {
      value += character
    }
  }
  return undefined
}

function splitActions(text: string): string[] {
  const actions: string[] = []
  let current = ''
  let quote = false
  let escaped = false
  for (const character of text) {
    if (escaped) {
      current += character
      escaped = false
    } else if (character === '\\') {
      current += character
      escaped = true
    } else if (character === "'") {
      current += character
      quote = !quote
    } else if (character === ',' && !quote) {
      actions.push(current.trim())
      current = ''
    } else {
      current += character
    }
  }
  if (current.trim()) actions.push(current.trim())
  return actions
}

function unescapeActionText(value: string): string {
  let result = ''
  let escaped = false
  for (const character of value) {
    if (escaped) {
      result += character
      escaped = false
    } else if (character === '\\') {
      escaped = true
    } else {
      result += character
    }
  }
  return escaped ? `${result}\\` : result
}

/** 解析表单生成的单条 SecRule，无法安全映射的复杂规则返回 undefined。 */
export function parseWafRuleSecLang(text: string): WafRuleForm | undefined {
  const source = text.trim()
  if (!source.startsWith('SecRule ')) return undefined
  const variableEnd = source.indexOf(' ', 8)
  if (variableEnd <= 8) return undefined
  const variable = source.slice(8, variableEnd)
  if (!wafRuleVariables.some(item => item.value === variable)) return undefined
  let cursor = variableEnd + 1
  const condition = readQuotedText(source, cursor)
  if (!condition) return undefined
  cursor = condition.next
  while (cursor < source.length && /\s/.test(source[cursor]!)) cursor += 1
  const actionText = readQuotedText(source, cursor)
  if (!actionText || actionText.next !== source.length) return undefined

  const conditionParts = unescapeActionText(condition.value).match(/^(\S+)(?:\s([\s\S]*))?$/)
  if (!conditionParts || !wafRuleOperators.some(item => item.value === conditionParts[1])) return undefined
  const value = conditionParts[2] ?? ''
  const form: WafRuleForm = {
    ...defaultWafRuleForm(),
    variable,
    operator: conditionParts[1]!,
    value,
    message: '',
  }
  let action: WafRuleForm['action'] | undefined
  let idSeen = false
  let phaseSeen = false
  let statusSeen = false
  let messageSeen = false
  for (const item of splitActions(actionText.value)) {
    if (item === 'deny' || item === 'pass' || item === 'log') {
      if (action) return undefined
      action = item
      continue
    }
    const separator = item.indexOf(':')
    if (separator < 1) return undefined
    const key = item.slice(0, separator)
    const itemValue = item.slice(separator + 1)
    if (key === 'id' && /^\d+$/.test(itemValue)) {
      if (idSeen) return undefined
      idSeen = true
    } else if (key === 'phase' && /^\d+$/.test(itemValue)) {
      if (phaseSeen) return undefined
      phaseSeen = true
      form.phase = Number(itemValue)
    } else if (key === 'status' && /^\d+$/.test(itemValue)) {
      if (statusSeen) return undefined
      statusSeen = true
      form.status = Number(itemValue)
    } else if (key === 'msg' && itemValue.startsWith("'") && itemValue.endsWith("'")) {
      if (messageSeen) return undefined
      messageSeen = true
      form.message = unescapeActionText(itemValue.slice(1, -1))
    } else if (key !== 'id') {
      return undefined
    }
  }
  if (!action || !idSeen || !phaseSeen || (action === 'deny' && !statusSeen)) return undefined
  form.action = action
  return validateWafRuleForm(form) ? undefined : form
}

/** 表单字段的基本校验，失败时返回面向管理台的中文提示。 */
export function validateWafRuleForm(form: WafRuleForm): string | undefined {
  if (!Number.isInteger(form.phase) || form.phase < 1 || form.phase > 5) return '规则阶段必须是 1 到 5'
  if (!form.variable.trim()) return '请选择检查变量'
  if (!form.operator.trim()) return '请选择匹配操作符'
  if (!form.value.trim()) return '匹配值不能为空'
  if (!['deny', 'pass', 'log'].includes(form.action)) return '规则动作无效'
  if (!Number.isInteger(form.status) || form.status < 100 || form.status > 599) return '响应状态码必须是 100 到 599'
  return undefined
}

