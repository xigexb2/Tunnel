/**
 * 按客户端的网络约束校验扩展地址，统一比较同一地址的不同写法。
 *
 * 创建时间：2026-12-15T22:42:29+08:00
 * 版本：0.0.3
 * 作者：xigexb
 */

/** 禁止十六进制、八进制、缩写等浏览器 URL 允许但标准 IPv4 不支持的写法。 */
function ipv4(text: string): boolean {
  const parts = text.split('.')
  return parts.length === 4 && parts.every(part => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)
}

/** 使用标准 URL 解析器压缩 IPv6，只有监听地址允许数字接口 scope。 */
function ipv6(text: string, allowScope = false): string | undefined {
  if (!text.includes(':')) return
  const marker = text.indexOf('%')
  const address = marker < 0 ? text : text.slice(0, marker)
  const scope = marker < 0 ? undefined : text.slice(marker + 1)
  if (!/^[\da-f:.]+$/i.test(address)) return
  if (scope !== undefined) {
    if (!allowScope || !/^\d+$/.test(scope)) return
    const value = Number(scope)
    if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) return
  }
  try {
    const normalized = new URL('http://[' + address + ']').hostname.slice(1, -1)
    return scope === undefined || Number(scope) === 0 ? normalized : normalized + '%' + Number(scope)
  } catch {
    return
  }
}

/** 代理目标在 Rust 侧比较前会把 IPv4 映射地址还原为 IPv4。 */
function canonical(ip: string): string {
  const match = /^::ffff:([\da-f]+):([\da-f]+)$/.exec(ip)
  if (!match) return ip
  const high = parseInt(match[1], 16)
  const low = parseInt(match[2], 16)
  return [high >> 8, high & 255, low >> 8, low & 255].join('.')
}

/** Rust 的 SocketAddr 比较使用 IpAddr，不保留 IPv6 scope，冲突判断保持同样语义。 */
function listenerIdentity(ip: string): string {
  return canonical(ip.split('%', 1)[0])
}

/** 插件目标限 IPv4 私网或 IPv6 本地唯一区域，不含回环和共享网段。 */
function privateIp(ip: string): boolean {
  if (ip.includes(':')) return /^f[cd][\da-f]{2}:/.test(ip)
  const [first, second] = ip.split('.').map(Number)
  return first === 10 || (first === 172 && second >= 16 && second <= 31) || (first === 192 && second === 168)
}

/** TUN 端点在私网外还允许共享地址段，不接受回环地址。 */
export function virtualIp(text: string, field: string): string {
  const ip = ipv4(text) ? text : ipv6(text)
  if (ip && privateIp(ip)) return ip
  if (ip?.startsWith('100.')) {
    const second = Number(ip.split('.')[1])
    if (second >= 64 && second <= 127) return ip
  }
  throw new Error(field + ' 需要私网 IP、100.64.0.0/10 共享地址或 IPv6 ULA 地址')
}

/** 按 SocketAddr 格式输出端点，避免不同端口文本绕过监听冲突检查。 */
function socket(ip: string, port: number): string {
  return (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + port
}

/**
 * 校验本机监听或固定上游。监听可绑定具体本机地址、回环或通配地址，
 * 上游仍只允许私网或回环，避免代理把请求转发到任意公网地址。
 */
export function endpoint(text: string, field: string, listen: boolean): string {
  const parts = /^(?:\[([^\]]+)\]|([\d.]+)):(\d+)$/.exec(text)
  const port = Number(parts?.[3])
  const ip = parts?.[1] ? ipv6(parts[1], listen) : parts?.[2] && ipv4(parts[2]) ? parts[2] : undefined
  if (!ip || !(port >= 1 && port <= 65535)) {
    throw new Error(field + ' 需填写 IP 和 1 至 65535 的端口，如 0.0.0.0:18090')
  }
  const target = listen ? ip : canonical(ip)
  const loopback = target === '::1' || target.startsWith('127.')
  if (listen && !bindableListenIp(target)) throw new Error(field + ' 不能使用广播或组播地址')
  if (!listen && !loopback && !privateIp(target)) throw new Error(field + ' 仅允许私网或回环地址')
  return socket(target, port)
}

/** 监听地址拒绝 IPv4 广播、IPv4/IPv6 组播，保留 0.0.0.0 与 :: 通配地址。 */
function bindableListenIp(ip: string): boolean {
  if (ip.includes(':')) return !/^ff/i.test(ip)
  return Number(ip.split('.')[0]) < 224
}

/** 判断两个监听是否可能在操作系统中占用同一端口。通配地址按保守规则覆盖同族及未知地址。 */
export function listenersOverlap(first: string, second: string): boolean {
  const parse = (value: string) => /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(value)
  const left = parse(first)
  const right = parse(second)
  if (!left || !right || left[3] !== right[3]) return false
  const leftIp = listenerIdentity(left[1] ?? left[2])
  const rightIp = listenerIdentity(right[1] ?? right[2])
  const leftAny = leftIp === '0.0.0.0' || leftIp === '::'
  const rightAny = rightIp === '0.0.0.0' || rightIp === '::'
  // 未指定地址可能占用双栈端口，因此跨族通配地址和任意具体地址均保守视为冲突。
  if (leftAny || rightAny) return true
  // 两个具体不同族地址可以分别复用端口。
  if (leftIp.includes(':') !== rightIp.includes(':')) return false
  return leftIp === rightIp
}

/** 白名单以请求中的主机与端口匹配，忽略域名大小写和末尾的根点。 */
export function targetKey(raw: string, field: string): string {
  const parts = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(raw)
  const port = Number(parts?.[3])
  if (parts && raw.length <= 260 && port >= 1 && port <= 65535) {
    if (parts[1]) {
      // 代理目标由运行时作为固定 SocketAddr 拨号，Rust 层拒绝 IPv6 区域编号。
      const ip = ipv6(parts[1])
      if (ip) return socket(canonical(ip), port)
    } else {
      const name = parts[2].replace(/\.$/, '')
      const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i
      if (name.length <= 253 && name.split('.').every(part => label.test(part))) {
        return socket(name.toLowerCase(), port)
      }
    }
  }
  throw new Error(field + ' 的请求目标无效，请填写主机和非零端口，如 app.test:80')
}

/** Host 改写只能带主机和可选端口，不能包含协议、路径或认证信息。 */
export function checkHost(value: string, field: string) {
  const parts = /^(?:\[([^\]]+)\]|[a-z0-9._~!$&'()*+,;=-]+)(?::(\d+))?$/i.exec(value)
  if (!parts || (parts[1] && !ipv6(parts[1])) || (parts[2] && !(Number(parts[2]) >= 1 && Number(parts[2]) <= 65535))) {
    throw new Error(field + ' 需填写有效的主机或主机加端口')
  }
}

/** 对齐 rustls 服务名校验，DNS 末段不能为纯数字或十六进制数。 */
export function checkServerName(value: string, field: string) {
  if (ipv4(value) || ipv6(value)) return
  const parts = value.replace(/\.$/, '').split('.')
  const label = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i
  if (value.length > 253 || !parts.every(part => label.test(part)) || /^(?:\d+|0x[\da-f]*)$/i.test(parts[parts.length - 1])) {
    throw new Error(field + ' 请填写上游证书的域名或 IP，不带端口和协议')
  }
}
