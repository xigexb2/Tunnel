/**
 * 从 Web 业务路由生成 Nginx 反向代理片段并标出需要手工确认的差异。
 * 创建时间：2026-12-15T16:55:36+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import type { HttpHeaderRule } from '../../generated/openapi'
import { validateHeaderRules } from '../../operations/mapping-editor/http-header-rules'
import { validPort } from '../../operations/mapping-editor/mapping-target'
import type { PublicRouteConfig, WebProxy } from '../public-api'
import { validRoutePath } from '../route/route-form'
import { parseWebTarget, websocketOnly } from '../route/web-target'
import { timeoutFields, validateProxy } from './proxy-options'
import { sensitiveHeader, sensitiveText } from './sensitive'

type Target = ReturnType<typeof parseWebTarget>
type Exported = { content: string; warnings: string[] }

// Nginx 会在双引号中继续编译变量。仅允许程序生成的变量，禁止将用户常量当表达式。
function literal(value: string) {
  if (/[\p{Cc}$]/u.test(value)) throw new Error('Nginx 配置中的固定值无法包含控制字符或美元符号，请修改后再导出')
  if (new TextEncoder().encode(value).length > 1024) throw new Error('待导出的 Nginx 指令参数超过 1024 字节')
  return '"' + value.replaceAll('\\', '\\\\').replaceAll('"', '\\"') + '"'
}

/** 仅允许普通域名和首段通配符，禁止在主机位置插入表达式。 */
function domain(value: string) {
  const host = value.toLowerCase().replace(/\.$/, '')
  if (host.length > 253 || !host.replace(/^\*\./, '').split('.')
    .every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
    throw new Error('请选择有效的业务域名')
  }
  return host
}

/** 拒绝 Nginx 变量或指令分隔符。 */
function headerName(value: string) {
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(value)) throw new Error('Nginx 导出的头名称仅支持字母、数字、连字符和下划线')
  return value
}

/** 只允许显式来源转换为已知的 Nginx 内置变量。 */
function headerValue(rule: HttpHeaderRule, warnings: Set<string>) {
  switch (rule.source) {
    case 'source_ip': return '$remote_addr'
    case 'source_port': return '$remote_port'
    case 'request_header': {
      const name = headerName(rule.value ?? '')
      if (name.includes('_')) throw new Error('原始请求头含下划线，无法无歧义地转换为 Nginx 请求头变量')
      return '$http_' + name.replaceAll('-', '_').toLowerCase()
    }
    case 'fixed': {
      if (!rule.value) warnings.add('空值请求头在 Nginx 中会被删除，空值响应头不会发送，请检查是否存在已隐藏的固定值')
      return literal(rule.value ?? '')
    }
    default: throw new Error('无法转换此 HTTP 头的值来源')
  }
}

/** 先排除敏感定义，再生成来源、协议升级和显式请求响应头。 */
function headerLines(config: Partial<PublicRouteConfig>, proxy: WebProxy, target: Target, warnings: Set<string>) {
  const keep = (rule: HttpHeaderRule) => {
    if (!sensitiveHeader(rule)) return true
    warnings.add('已省略可能包含凭据的 HTTP 头规则，请在启用前单独配置')
    return false
  }
  const request = validateHeaderRules(config.request_header_rules).filter(keep)
  const response = validateHeaderRules(config.response_header_rules).filter(keep)
  const mode = proxy.host_mode ?? (target.scheme ? 'proxy' : 'original')
  const host = mode === 'original' ? '$http_host' : mode === 'domain' ? '$host' : '$proxy_host'
  const lines = [
    'proxy_set_header Upgrade $http_upgrade;',
    'proxy_set_header Connection "upgrade";',
    'proxy_set_header X-Forwarded-For $remote_addr;',
    'proxy_set_header X-Forwarded-Proto $scheme;',
    'proxy_set_header X-Forwarded-Host $http_host;',
  ]
  if (!request.some(rule => rule.name === 'host')) {
    lines.push('proxy_set_header Host ' + host + ';')
    if (mode === 'proxy' && config.backends?.length) {
      warnings.add('Nginx 的 $proxy_host 指向负载组名，请按后端要求确认 Host')
    }
  }
  const clear = new Set(proxy.clear_request_headers)
  for (const rule of request) {
    if (clear.has(rule.name)) throw new Error('同一请求头不能同时设置和删除，请检查请求头配置')
    lines.push('proxy_set_header ' + headerName(rule.name) + ' ' + headerValue(rule, warnings) + ';')
  }
  for (const name of clear) lines.push('proxy_set_header ' + headerName(name) + ' "";')
  // Nginx 的 add_header 默认追加响应头，先隐藏同名上游字段以匹配覆盖语义。
  const hide = new Set(proxy.hide_headers)
  for (const rule of response) hide.add(rule.name)
  for (const name of hide) lines.push('proxy_hide_header ' + headerName(name) + ';')
  for (const rule of response) {
    lines.push('add_header ' + headerName(rule.name) + ' ' + headerValue(rule, warnings) + ' always;')
  }
  return lines
}

/** 未显式指定超时或请求体限制时保留 Nginx 所在环境的默认值。 */
function proxyLines(proxy: WebProxy, targets: Target[], warnings: Set<string>) {
  const lines = ['proxy_http_version 1.1;', 'proxy_buffering off;', 'proxy_request_buffering off;']
  for (const { key } of timeoutFields) {
    const value = proxy[key]
    if (value != null) lines.push('proxy_' + key.replace(/_ms$/, '') + ' ' + value + 'ms;')
  }
  if (proxy.client_max_body_size != null) lines.push('client_max_body_size ' + proxy.client_max_body_size + ';')
  if (proxy.redirect && (sensitiveText(proxy.redirect.from) || sensitiveText(proxy.redirect.to))) {
    warnings.add('已省略可能包含凭据的重定向规则')
    lines.push('proxy_redirect off;')
  } else if (proxy.redirect) {
    const { from, to } = proxy.redirect
    if (from.startsWith('~')) throw new Error('以 ~ 开头的 Location 前缀会被 Nginx 解释成正则，请手动转换')
    lines.push('proxy_redirect ' + literal(from) + ' ' + literal(to) + ';')
  } else {
    lines.push('proxy_redirect off;')
  }
  if (targets[0].secure) {
    lines.push('proxy_ssl_server_name on;', 'proxy_ssl_verify on;', 'proxy_ssl_verify_depth 4;',
      'proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;')
    warnings.add('HTTPS 回源开启证书验证，请确认本机 CA 信任库路径和上游证书域名')
    if (proxy.ssl_name) lines.push('proxy_ssl_name ' + proxy.ssl_name + ';')
    else if (targets.length > 1) {
      const names = new Set(targets.map(t => t.authority.split(':')[0]))
      if (names.size !== 1) throw new Error('HTTPS 负载组使用多个主机名，请先设置所有成员证书都包含的回源 TLS 校验名')
      lines.push('proxy_ssl_name ' + targets[0].authority.split(':')[0] + ';')
    }
  } else if (proxy.ssl_name) warnings.add('明文回源不使用 TLS 校验名，已省略此项')
  return lines
}

// 同一代理块只能使用一套协议和路径改写规则，拒绝悄悄丢弃无法合并的成员。
function upstream(targets: Target[], host: string, port: number, path: string, lines: string[]) {
  const primary = targets[0]
  if (targets.length === 1) return primary.authority
  const addresses = targets.map(t => t.authority.split(':')[0] + ':' + t.port)
  if (new Set(addresses).size !== targets.length) throw new Error('不同客户端使用相同上游地址，Nginx 无法按客户端区分目标')
  if (targets.some(t => t.secure !== primary.secure || t.path !== primary.path
    || websocketOnly(t.value) !== websocketOnly(primary.value))) {
    throw new Error('同一 Nginx 负载组的协议和回源路径须一致，请拆分后导出')
  }
  let id = 0
  for (const ch of [host, port, path, ...addresses].join('|')) id = (Math.imul(id, 31) + ch.charCodeAt(0)) >>> 0
  const name = 'tunnel_' + id.toString(16)
  lines.push('upstream ' + name + ' {', ...addresses.map(address => '    server ' + address + ';'), '}', '')
  return name
}

/** 导出可放入 http 块的配置片段。凭据、证书和客户端身份不写入文件。 */
export function exportNginx(config: Partial<PublicRouteConfig>): Exported {
  if (config.kind && config.kind !== 'http') throw new Error('仅 Web 反向代理可导出 Nginx 配置')
  const port = config.listen_port
  if (!validPort(port)) throw new Error('请先选择有效的业务监听端口')
  const host = domain(config.host ?? '')
  const path = config.path || '/'
  if (!validRoutePath(path)) throw new Error('请先填写有效的路径前缀')
  if (!config.web_tls && (config.force_https || config.web_http3)) throw new Error('强制 HTTPS 和 HTTP/3 需要先启用入口 TLS')
  const proxy = validateProxy(config.web_proxy ?? undefined) ?? {}
  const targets = [config.target ?? '', ...(config.backends ?? []).map(t => t.target)].map(parseWebTarget)
  if (targets.length > 8) throw new Error('每条路由最多导出 8 个回源目标')
  const warnings = new Set(['仅导出 Web 代理规则。Nginx 须能直接访问上游，客户端绑定、隧道与访问权限需要单独配置'])
  if (config.enabled === false) warnings.add('当前路由未启用，加载此文件会开启 Nginx 监听')
  if (config.username || config.route_user) warnings.add('未导出 Basic 认证和用户名匹配，请先在 Nginx 中配置访问控制')
  if (config.health_check || config.proxy_protocol) warnings.add('未导出主动健康检查或 PROXY 协议，请手动配置')
  const lines: string[] = []
  const authority = upstream(targets, host, port, path, lines)
  lines.push('server {', '    listen ' + port + (config.web_tls ? ' ssl;' : ';'), '    server_name ' + host + ';')
  if (config.web_tls) {
    warnings.add('入口证书和私钥仅提供示例路径，请替换成本机文件。Tunnel 证书在「域名与证书」中管理')
    lines.push('    ssl_certificate /etc/nginx/ssl/example.pem;', '    ssl_certificate_key /etc/nginx/ssl/example.key;')
    if (config.force_https) lines.push('    error_page 497 =308 https://$host:$server_port$request_uri;')
    if (config.web_http3) {
      lines.push('    listen ' + port + ' quic reuseport;')
      warnings.add('HTTP/3 需要 Nginx QUIC 模块和同端口 UDP，请根据站点设置 Alt-Svc')
    }
  }
  const primary = targets[0]
  const url = (primary.secure ? 'https://' : 'http://') + authority + primary.path
  lines.push('', '    location ' + literal(path) + ' {')
  if (websocketOnly(primary.value)) lines.push('        if ($http_upgrade = "") { return 426; }')
  const settings = ['proxy_pass ' + literal(url) + ';', ...proxyLines(proxy, targets, warnings),
    ...headerLines(config, proxy, primary, warnings)]
  lines.push(...settings.map(line => '        ' + line), '    }', '}', '')
  const notes = [...warnings]
  return { content: [...notes.map(note => '# ' + note), '', ...lines].join('\n'), warnings: notes }
}
