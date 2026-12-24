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

