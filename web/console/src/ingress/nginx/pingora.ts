/**
 * 转换 Pingora YAML 中显式声明的 Web 路由，隔离进程选项与 Tunnel 扩展。
 * 创建时间：2026-12-15T16:55:00+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import { stringify } from 'yaml'
import { validPort } from '../../operations/mapping-editor/mapping-target'
import type { PublicRouteConfig } from '../public-api'
import { validRoutePath } from '../route/route-form'
import { parseWebTarget, websocketOnly } from '../route/web-target'
import { fields, readYaml, type Fields } from '../../config-files/yaml'
import { routeOptions } from './pingora-options'
import { sensitiveText } from './sensitive'
import { report, SyntaxIssue, type NginxCandidate, type NginxResult } from './syntax'

/** 与 Nginx 预览共用候选数量上限，避免一次生成大量下拉选项。 */
const maxRoutes = 128
/** Pingora 0.9.1 的 ServerConf 默认忽略未知顶层键，路由由使用方读取。 */
const extension = 'tunnel.routes 是 Tunnel 扩展，Pingora ServerConf 只读取进程配置，应用需自行加载路由。'
/** 仅这些字段能影响当前路由，其他配置保留为人工核对提示。 */
const routeKeys = new Set([
  'label', 'name', 'host', 'domain', 'server_name', 'path', 'listen', 'listen_port',
  'web_tls', 'tls', 'web_http3', 'http3', 'force_https', 'upstream', 'target',
  'web_proxy', 'request_header_rules', 'response_header_rules',
])

/** 自动识别仅供选择解析器，读取路由前仍进行完整检查。 */
export function looksLikePingora(raw: string): boolean {
  const first = raw.split(/\r?\n/).find(line => line.trim() && !line.trimStart().startsWith('#'))?.trimStart()
  return !!first && /^(?:---|%YAML|\{|["']?[\w.-]+["']?\s*:)/.test(first)
}

/** 不把字符串 false、证书路径或未知 TLS 结构当作开关。 */
function flag(value: unknown): boolean {
  if (value === undefined) return false
  if (typeof value !== 'boolean') throw new Error('TLS、HTTP/3 与强制 HTTPS 开关请使用 true 或 false')
  return value
}

/** 验证域名并保留已登记的通配域名形式。 */
function hostname(value: unknown) {
  if (typeof value !== 'string') throw new Error('host 须为单个域名')
  const host = value.trim().replace(/\.$/, '').toLowerCase()
  const parts = host.replace(/^\*\./, '').split('.')
  if (host.length > 253 || parts.length > 32 || !parts.every(v => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(v))
    || (host.startsWith('*.') && (parts.length < 2 || /^[\d.]+$/.test(parts.join('.'))))) {
    throw new Error('请填写有效的业务域名或 IPv4 地址')
  }
  return host
}

/** 监听地址由网关控制，文件中的具体绑定地址不能无提示丢弃。 */
function listener(value: unknown, warn: (message: string) => void) {
  if (value === undefined) {
    warn('请在端口池中选择监听端口')
    return undefined
  }
  let address: unknown = value
  if (fields(value)) {
    address = value.address ?? value.port
    if (typeof value.address === 'string' && typeof value.port === 'number') address = value.address + ':' + value.port
    if (Object.keys(value).some(k => !['address', 'host', 'port', 'tls'].includes(k))) {
      warn('listen 只读取端口和 TLS 开关，请核对其他监听选项')
    }
  }
  const match = typeof address === 'string' || typeof address === 'number'
    ? /^(?:(\*|(?:\d{1,3}\.){3}\d{1,3}):)?(\d+)$/.exec(String(address)) : null
  const port = Number(match?.[2])
  if (!match || !validPort(port) || match[1]?.split('.').some(s => Number(s) > 255)) {
    throw new Error('listen 须为 1 至 65535 的端口或 IPv4 地址加端口')
  }
  if ((match[1] && !['0.0.0.0', '*'].includes(match[1])) || (fields(value) && value.host !== undefined)) {
    warn('仅采用监听端口，绑定地址由 Tunnel 网关控制')
  }
  return port
}

/** 支持 URL、主机加端口和单层上游组，不递归解析上游名称。 */
function upstreams(input: unknown, groups: unknown, warn: (message: string) => void) {
  let value = typeof input === 'string' && fields(groups) && Object.hasOwn(groups, input) ? groups[input] : input
  if (fields(value) && (value.servers || value.backends)) {
    if (Object.keys(value).length > 1) warn('上游组只读取成员地址，请手动核对负载策略')
    value = value.servers ?? value.backends
  }
  const members = Array.isArray(value) ? value : [value]
  if (!members.length || members.length > 8) throw new Error('每条路由需要 1 至 8 个上游')
  const targets = members.map(item => {
    let raw = item
    if (fields(item)) {
      if (Object.keys(item).some(k => !['address', 'url', 'host', 'port', 'tls'].includes(k))) {
        warn('上游成员只读取地址和 TLS 开关，请手动核对其余选项')
      }
      raw = item.url ?? item.address
      if (raw === undefined && typeof item.host === 'string' && typeof item.port === 'number' && validPort(item.port)) {
        raw = item.host + ':' + item.port
      }
      if (typeof raw === 'string' && item.tls !== undefined) {
        const secure = flag(item.tls)
        if (!raw.includes('://')) raw = (secure ? 'https://' : 'http://') + raw
        else if (parseWebTarget(raw).secure !== secure) throw new Error('上游 URL 与 TLS 开关冲突')
      }
    }
    if (typeof raw !== 'string') throw new Error('请填写 upstream 固定 URL 或主机和端口')
    if (sensitiveText(raw)) throw new Error('上游地址中不能包含凭据')
    return parseWebTarget(raw).value
  })
  if (targets.some(target => websocketOnly(target) !== websocketOnly(targets[0]))) {
    throw new Error('同一条路由不能混合普通 HTTP 和仅限 WebSocket 的上游')
  }
  return targets
}

/** 每条路由独立诊断，无效条目不会妨碍用户选择其他候选。 */
function candidate(row: unknown, defaults: Fields, line: number): NginxCandidate {
  const result: NginxCandidate = { line, config: {}, targets: [], diagnostics: [] }
  const warn = (message: string) => report(result.diagnostics, line, message)
  try {
    if (!fields(row)) throw new Error('每条路由须为配置对象')
    if (Object.keys(row).some(key => !routeKeys.has(key))) warn('已跳过不支持的路由字段，请核对访问控制和其他策略')
    const host = row.host ?? row.domain ?? row.server_name ?? defaults.host
    if (host === undefined) warn('请在表单中选择已登记的域名')
    const path = row.path ?? '/'
    if (typeof path !== 'string' || !validRoutePath(path)) throw new Error('path 须为有效路径前缀')
    if (sensitiveText(path)) throw new Error('路径中不能包含凭据')
    const label = row.label ?? row.name
    if (label !== undefined && (typeof label !== 'string' || /\p{Cc}/u.test(label) || new TextEncoder().encode(label).length > 120)) {
      throw new Error('路由名称须为不含控制字符且最多 120 字节的文本')
    }
    if (label && sensitiveText(label)) throw new Error('路由名称中不能包含凭据')
    const listen = row.listen ?? row.listen_port ?? defaults.listen
    const web_tls = flag(row.web_tls ?? row.tls ?? (fields(listen) ? listen.tls : undefined) ?? defaults.web_tls ?? defaults.tls)
    const web_http3 = flag(row.web_http3 ?? row.http3 ?? defaults.web_http3 ?? defaults.http3)
    const force_https = flag(row.force_https ?? defaults.force_https)
    if (!web_tls && (web_http3 || force_https)) throw new Error('HTTP/3 和强制 HTTPS 需要启用 TLS')
    const targets = upstreams(row.upstream ?? row.target ?? defaults.upstream, defaults.upstreams, warn)
    result.config = {
      kind: 'http', label, host: host === undefined ? '' : hostname(host), path,
      listen_port: listener(listen, warn), web_tls, web_http3, force_https, target: targets[0],
      ...routeOptions(row, warn),
    }
    result.targets = targets
  } catch (error) {
    report(result.diagnostics, line, error instanceof Error ? error.message : '该路由无法转换', 'error')
  }
  return result
}

/** 只导入显式路由，普通 ServerConf 文件不会被推断为可部署的业务配置。 */
export function parsePingora(raw: string): NginxResult {
  const result: NginxResult = { candidates: [], diagnostics: [] }
  try {
    const { root, positions } = readYaml(raw)
    if (root.tunnel !== undefined && !fields(root.tunnel)) throw new SyntaxIssue(1, 'tunnel 须为配置对象')
    if (root.tunnel && root.routes) throw new SyntaxIssue(1, '请只保留 tunnel.routes 或 routes 中的一组路由')
    const scope = root.tunnel ?? root
    const source = scope.routes ?? (scope.upstream !== undefined || scope.target !== undefined ? scope : [])
    const rows = Array.isArray(source) ? source : [source]
    if (!rows.length) throw new SyntaxIssue(1, '未找到显式路由。Pingora ServerConf 仅定义进程选项，请提供 tunnel.routes 或含 upstream 的路由')
    if (rows.length > maxRoutes) throw new SyntaxIssue(1, '候选路由超过 128 条，请分批导入')
    report(result.diagnostics, 1, '只转换显式 Web 路由，忽略 Pingora 进程选项。请核对自定义字段，重新选择目标客户端和证书。')
    for (const row of rows) {
      const line = fields(row) ? positions.get(row) ?? 1 : 1
      const listen = fields(row) ? row.listen ?? row.listen_port ?? scope.listen : undefined
      const entries = Array.isArray(listen) ? listen : [listen]
      if (!entries.length) throw new SyntaxIssue(line, 'listen 列表不能为空')
      if (result.candidates.length + entries.length > maxRoutes) throw new SyntaxIssue(line, '候选路由超过 128 条，请分批导入')
      // 相同端口的不同协议各自保留一个候选，不按端口号合并。
      for (const entry of entries) {
        result.candidates.push(candidate(fields(row) ? { ...row, listen: entry } : row, scope, line))
      }
    }
  } catch (error) {
    result.candidates.length = 0
    if (error instanceof SyntaxIssue) report(result.diagnostics, error.line, error.message, 'error')
    else report(result.diagnostics, 1, '无法读取 YAML，请检查语法或减小嵌套层数', 'error')
  }
  return result
}

/** 仅写入明确允许的路由字段，不序列化客户端标识、认证、健康探测头或密钥材料。 */
export function exportPingora(config: Partial<PublicRouteConfig> | Partial<PublicRouteConfig>[]) {
  const rows = Array.isArray(config) ? config : [config]
  if (!rows.length || rows.length > maxRoutes) throw new Error('每次可导出 1 至 128 条 Web 路由')
  const warnings = new Set([extension, '未导出客户端绑定、证书、认证、安全组、健康检查和中继配置，请在目标环境重新设置。'])
  const routes = rows.map(row => {
    if (row.kind && row.kind !== 'http') throw new Error('仅支持导出 Web 反向代理路由')
    if (!validPort(row.listen_port) || !row.host) throw new Error('导出前请选择业务域名和监听端口')
    const addresses = [row.target, ...(row.backends ?? []).map(item => item.target)]
    const input = {
      label: row.label, host: row.host, listen: row.listen_port, path: row.path, upstream: addresses,
      web_tls: row.web_tls, web_http3: row.web_http3, force_https: row.force_https, web_proxy: row.web_proxy,
      request_header_rules: row.request_header_rules, response_header_rules: row.response_header_rules,
    }
    const route = candidate(input, {}, 1)
    for (const item of route.diagnostics) {
      if (item.level === 'error') throw new Error(item.message)
      warnings.add(item.message)
    }
    const { kind, target, listen_port, ...options } = route.config
    return { ...options, listen: listen_port, upstream: route.targets.length === 1 ? target : route.targets }
  })
  const content = '# ' + extension + '\n' + stringify(
    { version: 1, daemon: false, threads: 1, tunnel: { routes } },
    { aliasDuplicateObjects: false, lineWidth: 0 },
  )
  // 多条路由可能先触及节点或词法上限，确保生成的文件还能在同一入口导入。
  readYaml(content)
  return { content, warnings: [...warnings] }
}
