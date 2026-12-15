/**
 * 校验 Tunnel 的 Web 代理选项，转换时仅保留允许的键。
 * 创建时间：2026-12-15T16:57:24+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import type { HttpHeaderRule } from '../../generated/openapi'
import { validateHeaderRules } from '../../operations/mapping-editor/http-header-rules'
import type { WebProxy } from '../public-api'
import { fields, type Fields } from '../../config-files/yaml'
import { validateProxy } from './proxy-options'
import { sensitiveHeader, sensitiveText } from './sensitive'

type Warn = (message: string) => void
/** 以毫秒或字节为单位，具体范围与路由表单共用校验。 */
const numbers = ['connect_timeout_ms', 'read_timeout_ms', 'send_timeout_ms', 'client_max_body_size'] as const
/** 只转换字段名列表，不从这些选项导入任何头部值。 */
const lists = ['hide_headers', 'clear_request_headers'] as const
/** 连接和握手字段由协议实现维护，也不能作为动态头的值来源。 */
const connection = /^(?:connection|keep-alive|proxy-connection|proxy-authenticate|proxy-authorization|te|trailer|transfer-encoding|upgrade|content-length|expect|sec-websocket-.*)$/

/** 未知选项给出提示，避免把未经校验的 YAML 整体复制进路由。 */
function proxy(value: unknown, warn: Warn): WebProxy | undefined {
  if (value == null) return
  if (!fields(value)) throw new Error('web_proxy 须为配置对象')
  if (Object.keys(value).some(key => ![...numbers, ...lists, 'host_mode', 'ssl_name', 'redirect'].includes(key))) {
    warn('未转换 web_proxy 中的未知选项，请核对代理策略')
  }
  const output: WebProxy = {}
  for (const key of numbers) {
    const n = value[key]
    if (n == null) continue
    if (typeof n !== 'number') throw new Error(key + ' 须为数值')
    output[key] = n
  }
  for (const key of lists) {
    const names = value[key]
    if (names == null) continue
    if (!Array.isArray(names) || names.length > 24 || !names.every(name => typeof name === 'string')) {
      throw new Error(key + ' 须为最多 24 个头名称的列表')
    }
    output[key] = names
  }
  const { host_mode, ssl_name, redirect } = value
  if (host_mode != null) {
    if (host_mode !== 'original' && host_mode !== 'domain' && host_mode !== 'proxy') throw new Error('上游 Host 模式无效')
    output.host_mode = host_mode
  }
  if (ssl_name != null) {
    if (typeof ssl_name !== 'string') throw new Error('上游证书域名须为文本')
    output.ssl_name = ssl_name
  }
  if (redirect != null) {
    if (!fields(redirect) || typeof redirect.from !== 'string' || typeof redirect.to !== 'string') {
      throw new Error('重定向规则需要 from 和 to 文本')
    }
    const { from, to } = redirect
    if (sensitiveText(from) || sensitiveText(to)) warn('已省略可能包含凭据的重定向规则')
    else output.redirect = { from, to }
  }
  return validateProxy(output)
}

/** 凭据规则不进入预览或导出文件，静态值和动态引用分别校验。 */
function rules(value: unknown, request: boolean, warn: Warn): HttpHeaderRule[] | undefined {
  if (value == null) return
  if (!Array.isArray(value) || value.length > 24) throw new Error('每个方向的 HTTP 头规则须为最多 24 条的列表')
  const output: HttpHeaderRule[] = []
  for (const item of value) {
    if (!fields(item) || typeof item.name !== 'string') throw new Error('HTTP 头规则需要名称')
    const { name, source } = item
    if (source !== 'fixed' && source !== 'request_header' && source !== 'source_ip' && source !== 'source_port') {
      throw new Error('HTTP 头规则来源无效')
    }
    const rule: HttpHeaderRule = { name, source }
    if (source === 'fixed' || source === 'request_header') {
      if (item.value != null && typeof item.value !== 'string') throw new Error('HTTP 头值须为文本')
      rule.value = item.value ?? ''
    }
    if (sensitiveHeader(rule)) { warn('已省略可能包含凭据的 HTTP 头规则'); continue }
    if (rule.value && (/\p{Cc}/u.test(rule.value) || new TextEncoder().encode(rule.value).length > 1024)) {
      throw new Error('HTTP 头值不能含控制字符且最多 1024 字节')
    }
    output.push(rule)
  }
  if (!output.length) return
  const checked = validateHeaderRules(output)
  for (const { name, source, value } of checked) {
    if (connection.test(name) || /^(?:forwarded$|x-forwarded-|x-tunnel-hook-)/.test(name)
      || (name === 'host' && (!request || source === 'source_ip' || source === 'source_port'))
      || (name === 'x-real-ip' && (!request || source !== 'source_ip'))
      || (source === 'request_header' && connection.test(value ?? ''))) {
      throw new Error('HTTP 头规则包含网关保留字段或不支持的来源')
    }
  }
  return checked
}

/** 导入和导出均走同一套白名单。 */
export function routeOptions(row: Fields, warn: Warn) {
  return {
    web_proxy: proxy(row.web_proxy, warn),
    request_header_rules: rules(row.request_header_rules, true, warn),
    response_header_rules: rules(row.response_header_rules, false, warn),
  }
}
