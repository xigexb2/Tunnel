/**
 * 表单和配置文件共用的设备扩展校验，检查插件参数、虚拟网络、监听冲突和存储大小。
 *
 * 创建时间：2026-12-15T22:43:17+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */
import { checkHost, checkServerName, endpoint, listenersOverlap, targetKey, virtualIp } from './extension-address'
import { pluginLabels, type ExtensionProfile, type Plugin, type PluginType, type VirtualNetwork } from './model'

type Fields = Record<string, unknown>

/** 和服务端协议一致，数量按数组分别限制，大小按整份序列化后的 UTF-8 文档计算。 */
const maxEntries = 16
const maxBytes = 24 * 1024
const encoder = new TextEncoder()

/** 反向代理只允许改写普通业务头，认证、来源、路由和连接字段由协议层处理。 */
const blockedHeaders = new Set([
  'host', 'content-length', 'transfer-encoding', 'authorization', 'cookie', 'expect',
  'connection', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'upgrade',
  'keep-alive', 'proxy-connection', 'forwarded', 'x-real-ip',
])

/** 按 UTF-8 计量协议字段，中文字符不按单个字节计算。 */
function bytes(value: string): number {
  return encoder.encode(value).length
}

/** 仅接受普通对象或无原型映射，避免把数组、日期等当作空配置。 */
function fields(value: unknown, where: string): Fields {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    throw new Error(where + ' 必须是对象')
  }
  return Object.fromEntries(Object.entries(value))
}

/** 对齐协议拒绝未知字段，切换插件类型后也不能保留其他类型的参数。 */
function checkKeys(row: Fields, allowed: string[], where: string) {
  for (const key of Object.keys(row)) {
    if (!allowed.includes(key)) throw new Error(where + ' 不支持字段 ' + key)
  }
}

/** 对应 serde 的字符串字段，拒绝未配对的 UTF-16 代理项。 */
function text(value: unknown, field: string): string {
  if (typeof value !== 'string' || /[\ud800-\udfff]/u.test(value)) throw new Error(field + ' 需要有效的字符串')
  return value
}

/** 缺省开关为关闭，显式 null 和字符串形式的布尔值不能作为开关。 */
function flag(value: unknown, field: string): boolean {
  if (value === undefined) return false
  if (typeof value !== 'boolean') throw new Error(field + ' 只能是 true 或 false')
  return value
}

/** 设备素材名相对所属目录，真实文件、权限和符号链接最终在设备上校验。 */
function asset(value: unknown, field: string): string {
  const path = text(value, field)
  if (bytes(path) > 240 || path.split('/').some(part => !/^[a-zA-Z0-9._-]+$/.test(part) || part === '.' || part === '..')) {
    throw new Error(field + ' 需填写 240 字节内的相对路径，每段只用英文字母、数字、点、下划线和短横线，禁止 . 和 ..')
  }
  return path
}

/** 静态目录的 URL 路径前缀允许中文，按文件服务的路径段限制校验。 */
function prefix(value: unknown, field: string): string {
  if (value === undefined) return ''
  const raw = text(value, field)
  let start = 0
  let end = raw.length
  while (start < end && raw[start] === '/') start++
  while (end > start && raw[end - 1] === '/') end--
  const trimmed = raw.slice(start, end)
  const parts = trimmed ? trimmed.split('/') : []
  if (bytes(trimmed) > 256 || parts.length > 32 || parts.some(part =>
    !part || bytes(part) > 255 || part.startsWith('.') || /[. ]$|[\p{Cc}\\:*?"<>|%]/u.test(part))) {
    throw new Error(field + ' 路径段无效，前缀最多 256 字节、32 层')
  }
  return raw
}

/** HTTP Basic 与 SOCKS5 分别限制用户名长度和保留字符。 */
function username(value: unknown, field: string, http: boolean): string {
  const name = text(value, field)
  const max = http ? 64 : 255
  if (!name || bytes(name) > max || /\p{Cc}/u.test(name) || (http && name.includes(':'))) {
    throw new Error(field + ' 需要 1 至 ' + max + ' 字节，不能含控制字符' + (http ? '或冒号' : ''))
  }
  return name
}

/** 规范化后再判断请求目标是否重复，保留用户配置的原始白名单键。 */
function targets(value: unknown, field: string): Record<string, string> {
  const map = fields(value, field)
  const keys = Object.keys(map).sort()
  if (!keys.length || keys.length > 64) throw new Error(field + ' 需要 1 至 64 个目标')
  const seen = new Set<string>()
  return Object.fromEntries(keys.map(key => {
    const location = field + ' 中的 ' + key
    const id = targetKey(key, location)
    if (seen.has(id)) throw new Error(location + ' 与其他请求目标重复')
    seen.add(id)
    return [key, endpoint(text(map[key], location), location, false)]
  }))
}

/** 请求头名称忽略大小写去重，计入名称和值的实际字节数。 */
function headers(value: unknown, field: string): Record<string, string> {
  if (value === undefined) return {}
  const map = fields(value, field)
  const keys = Object.keys(map).sort()
  if (keys.length > 32) throw new Error(field + ' 最多可改写 32 个请求头')
  const seen = new Set<string>()
  let size = 0
  return Object.fromEntries(keys.map(key => {
    const name = key.toLowerCase()
    const location = field + ' 中的 ' + key
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(key)) throw new Error(location + ' 请求头名称无效')
    // 表单和文件的键限制一致，确保导出的对象能再次安全地读取。
    if (['__proto__', 'prototype', 'constructor'].includes(key)
      || blockedHeaders.has(name) || name.startsWith('x-forwarded-') || name.startsWith('sec-websocket-')) {
      throw new Error(location + ' 不允许改写')
    }
    if (seen.has(name)) throw new Error(location + ' 与其他请求头重复')
    seen.add(name)
    const content = text(map[key], location)
    if (/[\x00-\x08\x0a-\x1f\x7f]/.test(content)) throw new Error(location + ' 的值含有非法字符')
    size += bytes(key) + bytes(content)
    if (size > 8192) throw new Error(field + ' 名称和值合计不能超过 8 KiB')
    return [key, content]
  }))
}

/** 类型必须是客户端实际支持的插件名。 */
function isPluginType(value: unknown): value is PluginType {
  return typeof value === 'string' && Object.hasOwn(pluginLabels, value)
}

/** 每种插件只组装适用字段，显式补齐协议默认值，便于比较两种编辑方式的结果。 */
function parsePlugin(input: unknown, index: number): Plugin {
  const where = '插件 ' + (index + 1)
  const row = fields(input, where)
  const type = row.type
  if (!isPluginType(type)) throw new Error(where + ' 的 type 缺失或不支持')
  const label = where + '（' + pluginLabels[type] + '）'
  const plugin: Plugin = { type, listen: endpoint(text(row.listen, label + ' listen'), label + ' listen', true) }
  const allowed = ['type', 'listen']
  if (type === 'static_file') {
    allowed.push('local_path', 'strip_prefix', 'directory_listing')
    plugin.local_path = asset(row.local_path, label + ' local_path')
    plugin.strip_prefix = prefix(row.strip_prefix, label + ' strip_prefix')
    plugin.directory_listing = flag(row.directory_listing, label + ' directory_listing')
    if ((row.http_user == null) !== (row.http_password_file == null)) {
      throw new Error(label + ' 的 http_user 与 http_password_file 需要同时填写或同时省略')
    }
  }
  if (type === 'http_proxy' || type === 'static_file') allowed.push('http_user', 'http_password_file')
  if (type === 'http_proxy' || (type === 'static_file' && row.http_user != null)) {
    plugin.http_user = username(row.http_user, label + ' http_user', true)
    plugin.http_password_file = asset(row.http_password_file, label + ' http_password_file')
  }
  if (type === 'unix_domain_socket') {
    allowed.push('unix_path')
    plugin.unix_path = asset(row.unix_path, label + ' unix_path')
  }
  if (type === 'socks5') {
    allowed.push('username', 'password_file', 'allow_bind', 'allow_udp')
    plugin.username = username(row.username, label + ' username', false)
    plugin.password_file = asset(row.password_file, label + ' password_file')
    plugin.allow_bind = flag(row.allow_bind, label + ' allow_bind')
    plugin.allow_udp = flag(row.allow_udp, label + ' allow_udp')
  }
  if (type === 'http_proxy' || type === 'socks5') {
    allowed.push('allowed_targets')
    plugin.allowed_targets = targets(row.allowed_targets, label + ' allowed_targets')
  }
  const reverse = type === 'http2http' || type === 'http2https' || type === 'https2http' || type === 'https2https'
  if (reverse || type === 'tls2raw') {
    allowed.push('upstream')
    plugin.upstream = endpoint(text(row.upstream, label + ' upstream'), label + ' upstream', false)
  }
  if (type === 'https2http' || type === 'https2https' || type === 'tls2raw') {
    allowed.push('tls_cert_file', 'tls_key_file')
    plugin.tls_cert_file = asset(row.tls_cert_file, label + ' tls_cert_file')
    plugin.tls_key_file = asset(row.tls_key_file, label + ' tls_key_file')
  }
  if (type === 'http2https' || type === 'https2https') {
    allowed.push('tls_server_name', 'tls_ca_file')
    plugin.tls_server_name = text(row.tls_server_name, label + ' tls_server_name')
    checkServerName(plugin.tls_server_name, label + ' tls_server_name')
    plugin.tls_ca_file = asset(row.tls_ca_file, label + ' tls_ca_file')
  }
  if (reverse) {
    allowed.push('rewrite_host', 'request_headers')
    if (row.rewrite_host != null) {
      plugin.rewrite_host = text(row.rewrite_host, label + ' rewrite_host')
      checkHost(plugin.rewrite_host, label + ' rewrite_host')
    }
    plugin.request_headers = headers(row.request_headers, label + ' request_headers')
  }
  checkKeys(row, allowed, label)
  return plugin
}

/** 虚拟网络两端 IP 必须同族。访问端只引用业务路径，提供端只配置监听。 */
function parseNetwork(input: unknown, index: number): VirtualNetwork {
  const where = '虚拟网络 ' + (index + 1)
  const row = fields(input, where)
  const role = row.role
  if (role !== 'provider' && role !== 'visitor') throw new Error(where + ' 的 role 只能是 provider 或 visitor')
  checkKeys(row, ['role', 'key_file', 'local_ip', 'destination_ip', role === 'provider' ? 'listen' : 'path'], where)
  const network: VirtualNetwork = {
    role,
    local_ip: virtualIp(text(row.local_ip, where + ' local_ip'), where + ' local_ip'),
    destination_ip: virtualIp(text(row.destination_ip, where + ' destination_ip'), where + ' destination_ip'),
    key_file: asset(row.key_file, where + ' key_file'),
  }
  if (network.local_ip.includes(':') !== network.destination_ip.includes(':')) {
    throw new Error(where + ' 的 local_ip 与 destination_ip 需同为 IPv4 或同为 IPv6')
  }
  if (role === 'provider') {
    network.listen = endpoint(text(row.listen, where + ' listen'), where + ' listen', true)
  } else {
    const path = text(row.path, where + ' path')
    if (path.length > 128 || !/^(?:\/[a-z0-9_-]+)+$/i.test(path) || /^\/_xigexb(?:\/|$)/.test(path)) {
      throw new Error(where + ' 的 path 需要有效的 STCP 路径，最多 128 字节，如 /site-link')
    }
    network.path = path
  }
  return network
}

/** 先收集所有监听，再校验上游，避免漏掉对后续条目的引用。 */
function checkConflicts(profile: ExtensionProfile) {
  const listenerEntries: Array<{ value: string; label: string }> = []
  const addresses = new Map<string, string>()
  /** 报错同时标出冲突两侧，便于用户定位和修改。 */
  function reserve(map: Map<string, string>, value: string, label: string) {
    const other = map.get(value)
    if (other) throw new Error(label + ' 与' + other + ' 重复（' + value + '）')
    map.set(value, label)
  }
  function reserveListener(value: string, label: string) {
    const other = listenerEntries.find(item => listenersOverlap(item.value, value))
    if (other) throw new Error(label + ' 与' + other.label + ' 重复（' + value + '）')
    listenerEntries.push({ value, label })
  }
  profile.plugins.forEach((entry, i) => reserveListener(entry.listen, '插件 ' + (i + 1) + ' listen'))
  profile.virtual_networks.forEach((entry, i) => {
    const label = '虚拟网络 ' + (i + 1)
    if (entry.listen) reserveListener(entry.listen, label + ' listen')
    reserve(addresses, entry.local_ip, label + ' local_ip')
    reserve(addresses, entry.destination_ip, label + ' destination_ip')
  })
  profile.plugins.forEach((entry, i) => {
    const peers = entry.upstream ? { upstream: entry.upstream } : entry.allowed_targets ?? {}
    for (const [key, target] of Object.entries(peers)) {
      const other = listenerEntries.find(item => listenersOverlap(item.value, target))
      if (other) throw new Error('插件 ' + (i + 1) + ' 的 ' + key + ' 不能指向' + other.label)
    }
  })
}

/** 存储层将未设置的 Option 序列化为 null，容量校验需包含这些字段。 */
function storedPlugin(plugin: Plugin) {
  if (plugin.type === 'static_file') return { http_user: null, http_password_file: null, ...plugin }
  if (plugin.request_headers) return { rewrite_host: null, ...plugin }
  return plugin
}

/** 未提供的数组视为空数组，明确指定的 null、对象或标量一律拒绝。 */
function entries(value: unknown, key: string): unknown[] {
  if (value === undefined) return []
  if (!Array.isArray(value)) throw new Error(key + ' 必须是数组')
  if (value.length > maxEntries) throw new Error(key + ' 最多允许 ' + maxEntries + ' 项')
  return Array.from(value)
}

/** 从不可信配置生成全新的草稿。任一项无效时抛出带位置的错误，不修改原对象。 */
export function validateProfile(input: unknown): ExtensionProfile {
  const source = fields(input, '扩展配置')
  checkKeys(source, ['plugins', 'virtual_networks'], '扩展配置')
  const profile = {
    plugins: entries(source.plugins, 'plugins').map(parsePlugin),
    virtual_networks: entries(source.virtual_networks, 'virtual_networks').map(parseNetwork),
  }
  checkConflicts(profile)
  const stored = JSON.stringify({ ...profile, plugins: profile.plugins.map(storedPlugin) })
  if (bytes(stored) > maxBytes) throw new Error('插件与虚拟网络合计超过 24 KiB，请精简配置')
  return profile
}
