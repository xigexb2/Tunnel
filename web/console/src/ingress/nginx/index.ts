/**
 * 从 Nginx 完整配置或局部片段提取 Web 反向代理候选路由。
 * 创建时间：2026-12-15T16:52:58+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import { parseWebTarget } from '../route/web-target'
import { validRoutePath } from '../route/route-form'
import { proxyOptions } from './options'
import { sensitiveText } from './sensitive'
import { effective, readDirectives, report, SyntaxIssue, type Directive, type NginxDiagnostic, type NginxResult } from './syntax'

export { MAX_NGINX_BYTES } from './syntax'
export type { NginxCandidate, NginxDiagnostic, NginxResult } from './syntax'

type Messages = NginxDiagnostic[]
type Listens = { listen_port?: number; web_tls?: boolean; web_http3?: boolean }
const maxCandidates = 128
const permissions = new Set([
  'allow', 'deny', 'satisfy', 'auth_basic', 'auth_basic_user_file', 'auth_request', 'auth_jwt',
  'ssl_verify_client', 'limit_except', 'internal', 'secure_link', 'access_by_lua_block',
])
const supported = new Set([
  'listen', 'server_name', 'proxy_pass', 'proxy_set_header', 'add_header', 'proxy_hide_header',
  'proxy_connect_timeout', 'proxy_read_timeout', 'proxy_send_timeout', 'proxy_ssl_name', 'ssl_name',
  'proxy_http_version', 'proxy_ssl_server_name', 'proxy_ssl_verify', 'proxy_redirect', 'proxy_buffering',
  'proxy_request_buffering', 'client_max_body_size',
])

/** 仅明确要求升级的片段转为 WS 专用路由，普通 Upgrade 头仍允许 HTTP。 */
function upgradeGuard(n: Directive) {
  return n.name === 'if' && n.args.join('') === '($http_upgrade=)' && n.children?.length === 1
    && n.children[0].name === 'return' && n.children[0].args.join('') === '426'
}

/** 497 是 Nginx 在 TLS 入口收到明文 HTTP 时的内部状态码。 */
function redirectsHttps(n: Directive) {
  return n.name === 'error_page' && /^497 =30[18] https:\/\/\$host(?::\$server_port)?\$request_uri$/.test(n.args.join(' '))
}

/** 不读取外部文件，不执行脚本或条件表达式。不能等效转换的访问限制须人工处理。 */
function inspect(nodes: Directive[], messages: Messages) {
  for (const n of nodes) {
    if (n.name === 'location' && n.children) continue
    if (upgradeGuard(n) || redirectsHttps(n) || (supported.has(n.name) && !n.children)) continue
    if (permissions.has(n.name) || n.name === 'if' || n.name === 'return') {
      report(messages, n.line, '无法自动转换 ' + n.name + '，请先核对访问限制或条件分支，再单独导入代理片段', 'error')
    } else if (n.name === 'include') report(messages, n.line, '未读取 include 文件，请将需要的代理配置直接粘贴进来')
    else if (n.name === 'ssl_certificate' || n.name === 'ssl_certificate_key') {
      report(messages, n.line, '不导入证书与密钥，请在域名管理中关联证书')
    } else if (n.name === 'proxy_ssl_trusted_certificate') {
      report(messages, n.line, '不读取自定义 CA 文件，回源证书须由网关信任')
    } else {
      const name = /^[a-z_][a-z0-9_]{0,63}$/i.test(n.name) ? n.name : '未知指令'
      report(messages, n.line, '未导入 ' + name + '，请核对其行为')
    }
  }
}

/** 合并同端口的 TLS 和 QUIC 入口，避免生成重复路由。 */
function listeners(nodes: Directive[], messages: Messages): Listens[] {
  const entries = new Map<string, Listens>()
  for (const { args, line } of nodes.filter(n => n.name === 'listen')) {
    const match = /^(?:(\*|(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:]+\]):)?(\d+)$/i.exec(args[0] ?? '')
    const port = Number(match?.[2])
    if (!match || port < 1 || port > 65535 || match[1]?.split('.').some(n => Number(n) > 255)) {
      report(messages, line, 'listen 需要 1–65535 的有效端口，已跳过')
      continue
    }
    if (match[1] && !['*', '0.0.0.0'].includes(match[1])) report(messages, line, '仅采用端口，绑定地址由 Tunnel 网关控制')
    const quic = args.includes('quic')
    const tls = args.includes('ssl') || quic
    if (args.slice(1).some(k => !['ssl', 'quic', 'http2', 'default_server', 'reuseport'].includes(k))) {
      report(messages, line, '忽略 listen 的额外套接字选项')
    }
    const key = port + '/' + tls
    entries.set(key, { listen_port: port, web_tls: tls, web_http3: quic || !!entries.get(key)?.web_http3 })
  }
  if (!entries.size) report(messages, nodes[0]?.line ?? 1, '请在端口池中选择监听端口')
  return entries.size ? Array.from(entries.values()) : [{}]
}

/** 保留已登记域名的选择机会，默认或动态域名不会写入配置。 */
function domains(nodes: Directive[], messages: Messages) {
  const hosts = new Set<string>()
  for (const node of nodes.filter(n => n.name === 'server_name')) {
    for (const arg of node.args) {
      const host = arg.toLowerCase().replace(/\.$/, '')
      const parts = host.replace(/^\*\./, '').split('.')
      const wildcard = host.startsWith('*.')
      if (host.length <= 253 && parts.length <= 32 && (!wildcard || (parts.length >= 2 && !/^[\d.]+$/.test(parts.join('.'))))
        && parts.every(v => /^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$/.test(v))) hosts.add(host)
      else report(messages, node.line, '未导入默认、动态或正则域名，请选择已登记的域名')
    }
  }
  if (!hosts.size) report(messages, nodes[0]?.line ?? 1, '请在表单中选择已登记的域名')
  return hosts.size ? Array.from(hosts) : ['']
}

/** 单层展开静态上游组，复用表单的地址规范化与校验。 */
function resolveTargets(pass: Directive, upstreams: Map<string, Directive>, ws: boolean, messages: Messages) {
  const raw = pass.args[0] ?? ''
  const parsed = /^(https?|wss?):\/\/([^/]+)(\/.*)?$/i.exec(raw)
  if (pass.args.length !== 1 || !parsed || raw.length > 512 || raw.includes('$') || sensitiveText(raw)) {
    report(messages, pass.line, 'proxy_pass 须为固定 URL，不能包含动态变量或凭据', 'error')
    return []
  }
  const scheme = ws ? parsed[1].toLowerCase().replace(/^http/, 'ws') : parsed[1].toLowerCase()
  const group = upstreams.get(parsed[2].toLowerCase())
  const servers = group?.children?.filter(n => n.name === 'server') ??
    [{ line: pass.line, args: [parsed[2]] }]
  const targets = new Set<string>()
  for (const { args, line } of servers) {
    if (args.includes('down')) { report(messages, line, '已跳过标记为 down 的目标'); continue }
    if (args.length > 1) report(messages, line, '上游权重、备用和失败策略未转换，请手动确认')
    if (args[0]?.includes('/') || !args[0]) { report(messages, line, '上游成员必须是主机和端口', 'error'); continue }
    // Nginx upstream 中 server 未写端口时固定取 80，与代理协议无关。
    const authority = group && !args[0].includes(':') ? args[0] + ':80' : args[0]
    try {
      targets.add(parseWebTarget(scheme + '://' + authority + (parsed[3] ?? '')).value)
    } catch (error) {
      report(messages, line, error instanceof Error ? error.message : '上游目标无法解析', 'error')
    }
    if (targets.size > 8) break
  }
  if (targets.size > 8 || !targets.size) report(messages, pass.line, '每条路由需要 1 至 8 个可用目标', 'error')
  return [...targets].slice(0, 8)
}

/** 服务块、域名、监听与路径按实际组合展开，每次只把用户选择的一条应用到草稿。 */
export function parseNginx(source: string): NginxResult {
  const result: NginxResult = { candidates: [], diagnostics: [] }
  const { candidates, diagnostics } = result
  try {
    const root = readDirectives(source)
    const blocks = root.filter(n => n.name === 'http' && n.children)
    if (blocks.length) inspect(root.filter(n => n.name !== 'http'), diagnostics)
    for (const scope of blocks.length ? blocks.map(n => n.children!) : [root]) {
      const upstreams = new Map<string, Directive>()
      for (const node of scope.filter(n => n.name === 'upstream' && n.children)) {
        const key = node.args[0]?.toLowerCase()
        if (!key || node.args.length !== 1 || upstreams.has(key)) throw new SyntaxIssue(node.line, 'upstream 名称缺失或重复')
        upstreams.set(key, node)
        inspect(node.children!.filter(n => n.name !== 'server'), diagnostics)
      }
      const servers = scope.filter(n => n.name === 'server' && n.children)
      const common = scope.filter(n => n.name !== 'server' && n.name !== 'upstream')
      if (servers.length) inspect(common, diagnostics)
      for (const server of servers.length ? servers.map(n => n.children!) : [common]) {
        const base: Messages = []
        const ports = listeners(server, base)
        const hosts = domains(server, base)
        const visit = (parents: Directive[][], nodes: Directive[], inherited: Messages, location?: Directive) => {
          const local = inherited.slice()
          const before = candidates.length
          inspect(nodes, local)
          const path = location?.args.at(-1) ?? '/'
          const invalidPath = !validRoutePath(path) || sensitiveText(path)
          if (location && (invalidPath || (location.args.length !== 1 && location.args.join(' ') !== '^~ ' + path))) {
            report(local, location.line, '只支持不含凭据的普通前缀与 ^~ 前缀路径，请手动转换正则或精确匹配', 'error')
          }
          const scopes = [...parents, nodes]
          const passes = nodes.filter(n => n.name === 'proxy_pass' && !n.children)
          if (passes.length) {
            if (passes.length > 1) report(local, passes[1].line, '同一范围存在多个 proxy_pass', 'error')
            const pass = passes[0]
            const targets = resolveTargets(pass, upstreams, nodes.some(upgradeGuard), local)
            const options = proxyOptions(scopes, local)
            const force = effective(scopes, 'error_page').some(redirectsHttps)
            for (const port of ports) for (const host of hosts) {
              if (candidates.length >= maxCandidates) throw new SyntaxIssue(pass.line, '候选路由超过 128 条，请分批导入')
              const config = {
                kind: 'http' as const, host, path: invalidPath ? '' : path, target: targets[0] ?? '', ...port, ...options,
                force_https: !!port.web_tls && force,
              }
              candidates.push({ line: pass.line, config, targets, diagnostics: local })
            }
          }
          for (const node of nodes) {
            if (node.name === 'location' && node.children) {
              visit(scopes, node.children, local, node)
            }
          }
          if (before === candidates.length && !nodes.some(n => n.name === 'location' && n.children)) {
            const line = location?.line ?? nodes[0]?.line ?? 1
            report(diagnostics, line, '该配置块未找到 proxy_pass，已跳过。请核对原站点的访问限制和重定向')
          }
        }
        visit(servers.length ? [common] : [], server, base)
      }
    }
    if (!candidates.length) report(diagnostics, 1, '未找到可转换的 proxy_pass 指令', 'error')
  } catch (error) {
    candidates.length = 0
    if (error instanceof SyntaxIssue) report(diagnostics, error.line, error.message, 'error')
    else report(diagnostics, 1, '配置解析失败，请检查语法后重试', 'error')
  }
  return result
}
