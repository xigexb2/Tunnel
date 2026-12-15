/**
 * 将 Nginx 有效代理设置转换为 Tunnel 的回源选项和双向头规则。
 * 创建时间：2026-12-15T16:51:14+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import type { HttpHeaderRule } from '../../generated/openapi'
import type { WebProxy } from '../public-api'
import { sensitiveHeader, sensitiveText } from './sensitive'
import { effective, report, type Directive, type NginxDiagnostic } from './syntax'

type Scope = Directive[][]
type Messages = NginxDiagnostic[]
const times = { proxy_connect_timeout: 'connect_timeout_ms', proxy_read_timeout: 'read_timeout_ms', proxy_send_timeout: 'send_timeout_ms' } as const
const duration: Record<string, number> = { ms: 1, s: 1000, m: 60000, h: 3600000, d: 86400000 }
const sizes: Record<string, number> = { k: 1024, m: 1048576, g: 1073741824 }
const connectionField = /^(?:connection|keep-alive|proxy-connection|proxy-authenticate|proxy-authorization|te|trailer|transfer-encoding|upgrade|content-length|expect|sec-websocket-.*)$/
const reserved = /^(?:forwarded|x-forwarded-.*|x-tunnel-hook-.*)$/
const fieldName = /^[a-z0-9!#$%&'*+.^_\x60|~-]{1,64}$/
const text = new TextEncoder()

/** 时长单位区分大小写，M 代表月，不能当作分钟使用。 */
function numberWithUnit(raw: string, units: Record<string, number>, fallback: number) {
  const match = /^(\d+)(ms|[a-z])?$/.exec(raw)
  if (!match) return NaN
  return Number(match[1]) * (match[2] ? units[match[2]] : fallback)
}

/** 禁止对重复的单值指令擅自选取一个值。 */
function one(scopes: Scope, name: string, errors: Messages) {
  const items = effective(scopes, name)
  if (items.length > 1 || (items[0] && items[0].args.length !== 1)) {
    report(errors, items[0].line, name + ' 重复或参数数量不正确', 'error')
    return
  }
  return items[0]
}

/** 仅转换网关支持的来源，不求值 Nginx 变量或模板。 */
function headerValue(name: string, value: string): HttpHeaderRule | undefined {
  if (value === '$remote_addr') return { name, source: 'source_ip' }
  if (value === '$remote_port') return { name, source: 'source_port' }
  if (/^\$http_[a-z\d_]+$/i.test(value)) {
    const from = value.slice(6).replaceAll('_', '-').toLowerCase()
    if (fieldName.test(from) && !connectionField.test(from)) return { name, source: 'request_header', value: from }
  }
  if (!value.includes('$') && text.encode(value).length <= 1024 && !/[\x00-\x1f\x7f]/.test(value)) {
    return { name, source: 'fixed', value }
  }
}

/** 自动生成的协议头、清除列表和可编辑头规则各自计数。 */
function headers(scopes: Scope, options: WebProxy, errors: Messages, request: boolean) {
  const rows: HttpHeaderRule[] = []
  const used = new Set<string>()
  const directive = request ? 'proxy_set_header' : 'add_header'
  for (const { line, args } of effective(scopes, directive)) {
    const name = args[0]?.toLowerCase()
    const value = args[1]
    if (!fieldName.test(name ?? '') || (args.length !== 2 && (request || args.length !== 3 || args[2] !== 'always'))) {
      report(errors, line, directive + ' 需要合法的头名称和单个值', 'error')
      continue
    }
    if (used.has(name)) {
      report(errors, line, '同方向头名称不能重复', 'error')
      continue
    }
    used.add(name)
    if (request && name === 'host') {
      if (value === '$host') { options.host_mode = 'domain'; continue }
      if (value === '$http_host') { options.host_mode = 'original'; continue }
      if (value === '$proxy_host') { options.host_mode = 'proxy'; continue }
      const fixed = /^[a-z0-9._-]+(?::(\d{1,5}))?$/i.exec(value)
      const port = Number(fixed?.[1] ?? 80)
      if (!fixed || port < 1 || port > 65535) {
        report(errors, line, '无法转换 Host 表达式，请手动选择回源 Host', 'error')
        continue
      }
      delete options.host_mode
    }
    // 升级与来源头由网关根据真实连接重建，不能透传客户端伪造的转发链。
    if (request && (
      (name === 'upgrade' && value === '$http_upgrade') ||
      (name === 'connection' && ['', 'close', 'upgrade', '$connection_upgrade'].includes(value.toLowerCase())) ||
      (name === 'x-forwarded-proto' && value === '$scheme') ||
      (name === 'x-forwarded-host' && ['$host', '$http_host'].includes(value)) ||
      (name === 'x-forwarded-for' && ['$proxy_add_x_forwarded_for', '$remote_addr'].includes(value))
    )) {
      if (name === 'x-forwarded-for' && value !== '$remote_addr') {
        report(errors, line, 'X-Forwarded-For 由网关按真实来源重建，不保留外部追加链')
      }
      continue
    }
    if (connectionField.test(name) || reserved.test(name) || (!request && name === 'host') || (name === 'x-real-ip' && (!request || value !== '$remote_addr'))) {
      report(errors, line, '此头由网关管理，未导入 ' + name)
      continue
    }
    if (request && value === '') {
      const clear = options.clear_request_headers ??= []
      if (clear.length >= 24) report(errors, line, '最多清除 24 个请求头', 'error')
      else clear.push(name)
      continue
    }
    if (!request && !args[2]) report(errors, line, '响应头规则对全部响应生效，请核对 add_header 的适用范围')
    if (!request && !value) { report(errors, line, '空响应头未导入，请手动确认'); continue }
    const rule = headerValue(name, value)
    if (!rule) report(errors, line, directive + ' 含不支持的变量、控制字符或过长的值', 'error')
    else if (sensitiveHeader(rule)) report(errors, line, '已省略可能包含凭据的 HTTP 头规则，请在表单中单独确认')
    else if (rows.length >= 24) report(errors, line, '每个方向最多导入 24 条头规则', 'error')
    else rows.push(rule)
  }
  return rows
}

/** 只保留当前路由实际继承的选项，其他参数由网关的默认策略决定。 */
export function proxyOptions(scopes: Scope, errors: Messages) {
  const web_proxy: WebProxy = { host_mode: 'proxy' }
  for (const [name, field] of Object.entries(times)) {
    const node = one(scopes, name, errors)
    if (!node) continue
    const ms = numberWithUnit(node.args[0], duration, 1000)
    if (!Number.isSafeInteger(ms) || ms < 100 || ms > 86400000) {
      report(errors, node.line, name + ' 须为 100 毫秒至 24 小时的单个时长', 'error')
    } else web_proxy[field] = ms
  }
  const size = one(scopes, 'client_max_body_size', errors)
  if (size) {
    const bytes = numberWithUnit(size.args[0].toLowerCase(), sizes, 1)
    if (Number.isSafeInteger(bytes)) web_proxy.client_max_body_size = bytes
    else report(errors, size.line, 'client_max_body_size 的大小或单位无效', 'error')
  }
  const tlsName = one(scopes, 'proxy_ssl_name', errors) ?? one(scopes, 'ssl_name', errors)
  if (tlsName) {
    const name = tlsName.args[0].toLowerCase().replace(/\.$/, '')
    if (name !== '$proxy_host') {
      if (name.length <= 253 && !/^\d+$/.test(name.split('.').at(-1)!) && name.split('.').every(label => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(label))) web_proxy.ssl_name = name
      else report(errors, tlsName.line, '回源 TLS 名称必须是固定的 DNS 名称', 'error')
    }
  }
  for (const name of ['proxy_ssl_verify', 'proxy_ssl_server_name', 'proxy_http_version', 'proxy_buffering', 'proxy_request_buffering']) {
    const node = one(scopes, name, errors)
    const expected = name.endsWith('buffering') ? 'off' : name === 'proxy_http_version' ? '1.1' : 'on'
    if (node && node.args[0] !== expected) report(errors, node.line, name + ' 无法直接转换，Tunnel 使用 ' + expected)
  }
  const request_header_rules = headers(scopes, web_proxy, errors, true)
  const response_header_rules = headers(scopes, web_proxy, errors, false)
  const replaced = new Set(response_header_rules.map(rule => rule.name))
  for (const node of effective(scopes, 'proxy_hide_header')) {
    const name = node.args[0]?.toLowerCase()
    if (node.args.length !== 1 || !fieldName.test(name) || connectionField.test(name) || reserved.test(name) || ['host', 'x-real-ip'].includes(name)) {
      report(errors, node.line, '无法隐藏该响应头', 'error')
      continue
    }
    // Tunnel 覆盖同名响应头，无需重复导入导出器生成的隐藏规则。
    if (replaced.has(name) || web_proxy.hide_headers?.includes(name)) continue
    const hidden = web_proxy.hide_headers ??= []
    if (hidden.length >= 24) report(errors, node.line, '最多隐藏 24 个响应头', 'error')
    else hidden.push(name)
  }
  const redirects = effective(scopes, 'proxy_redirect')
  const redirect = redirects[0]
  if (redirects.length > 1) {
    report(errors, redirects[1].line, '仅支持一条 proxy_redirect，未自动转换')
  } else if (redirect && !(redirect.args.length === 1 && redirect.args[0] === 'off')) {
    const [from, to] = redirect.args
    if (redirect.args.length !== 2 || !from.trim() || /^~/.test(from) || /[$\p{Cc}]/u.test(from + to)) {
      report(errors, redirect.line, '仅支持一条固定前缀 proxy_redirect，未自动转换')
    } else if (text.encode(from).length > 1024 || text.encode(to).length > 1024) {
      report(errors, redirect.line, '重定向前缀超过 1024 字节，未自动转换')
    } else if (sensitiveText(from) || sensitiveText(to)) {
      report(errors, redirect.line, '已省略可能包含凭据的重定向规则')
    } else web_proxy.redirect = { from, to }
  }
  return { web_proxy, request_header_rules, response_header_rules }
}
