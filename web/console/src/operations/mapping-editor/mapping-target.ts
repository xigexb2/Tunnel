import type { MappingInput } from '../../api'
import type { TargetAdapter, TargetProtocol } from '../../generated/openapi'
import { validateHeaderRules } from './http-header-rules'

export type { TargetAdapter, TargetProtocol }
export const targetProtocols: readonly TargetProtocol[] = ['tcp', 'udp', 'http', 'https', 'ws', 'wss']
export type MappingDraftInput = MappingInput
export type TargetAddress = { host: string; port?: number }

export function splitTarget(target: string): TargetAddress {
  const parsed = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(target.trim())
  const host = parsed?.[1] ?? parsed?.[2]
  if (!host) return { host: target }
  const port = Number(parsed?.[3])
  return { host, port: validPort(port) ? port : undefined }
}

export function validPort(port: number | undefined): port is number {
  return typeof port === 'number' && Number.isInteger(port) && port > 0 && port <= 65535
}

function validIpv6(name: string, allowScope: boolean): boolean {
  const parts = /^([0-9a-f:.]+)(?:%(\d+))?$/i.exec(name)
  if (!parts || (parts[2] !== undefined && (!allowScope || Number(parts[2]) > 0xffff_ffff))) return false
  try {
    const normalized = new URL('http://[' + parts[1] + ']').hostname
    return normalized !== '[::]' && !/^\[ff[0-9a-f]{2}:/.test(normalized)
  } catch {
    return false
  }
}

function validDnsName(name: string): boolean {
  const domain = name.endsWith('.') ? name.slice(0, -1) : name
  return domain.length <= 253 && /[a-z]/i.test(domain)
    && domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
}

function validIpv4(name: string): boolean {
  const octets = name.split('.')
  if (octets.length !== 4 || !octets.every(value => /^(?:0|[1-9][0-9]{0,2})$/.test(value))) return false
  const values = octets.map(Number)
  const first = values[0] ?? 0
  return values.every(value => value <= 255) && values.some(value => value !== 0) && (first < 224 || first > 239)
}

export function targetHost(host: string, allowScope = false, ipOnly = false): string {
  const value = host.trim()
  const name = value.replace(/^\[(.+)\]$/, '$1')
  const valid = name.includes(':') ? validIpv6(name, allowScope)
    : value === name && (validIpv4(name) || (!ipOnly && validDnsName(name)))
  if (!valid) {
    throw new Error(ipOnly ? '请输入可连接的 IPv4 或 IPv6 地址' : '请输入可连接的内网域名、IPv4 或 IPv6 地址')
  }
  return name
}

export function targetAuthority({ host, port }: TargetAddress): string {
  if (!validPort(port)) throw new Error('请输入 1 至 65535 的整数端口')
  const name = targetHost(host, true)
  return (name.includes(':') ? '[' + name + ']' : name) + ':' + port
}

export const webProtocol = (protocol?: TargetProtocol) => protocol === 'http' || protocol === 'https'
export const websocketProtocol = (protocol?: TargetProtocol) => protocol === 'ws' || protocol === 'wss'

export function defaultAdapter(): TargetAdapter {
  return { path: '/', method: 'POST', encoding: 'raw', key: '' }
}

export function targetSettings(ingress: MappingInput['kind'], target: TargetProtocol, idleMs: number | undefined, adapter: TargetAdapter) {
  const output: Pick<MappingDraftInput, 'target_protocol' | 'target_idle_ms' | 'target_adapter'> = {}
  if (ingress !== target) output.target_protocol = target
  if (ingress === 'udp' && target === 'tcp') {
    if (idleMs == null || !Number.isInteger(idleMs) || idleMs < 1000 || idleMs > 300000) {
      throw new Error('TCP 连接空闲超时须为 1000 至 300000 毫秒')
    }
    output.target_idle_ms = idleMs
  }
  if (webProtocol(target) || websocketProtocol(target)) {
    const rules = validateHeaderRules(adapter.request_headers)
    const requestHeaders = rules.length ? { request_headers: rules } : {}
    const path = adapter.path.trim() || '/'
    if (!path.startsWith('/') || path.startsWith('//') || /[^\x21-\x7e]|[\\#]/.test(path) || path.length > 1024) {
      throw new Error('请求路径须以 / 开头，且不能包含空白、反斜线或片段')
    }
    if (websocketProtocol(target)) {
      output.target_adapter = { path, method: 'GET', encoding: 'raw', ...requestHeaders }
    } else {
      const key = adapter.key?.trim()
      if (adapter.encoding !== 'raw' && (!key || !/^[A-Za-z0-9_.-]{1,64}$/.test(key))) {
        throw new Error('参数名须为 1 至 64 个英文字母、数字、下划线、短横线或点')
      }
      output.target_adapter = { path, method: adapter.method, encoding: adapter.encoding, ...requestHeaders,
        ...(adapter.encoding === 'raw' ? {} : { key }) }
    }
  }
  return output
}

export function mappingProtocol(row: MappingDraftInput): string {
  const ingress = row.kind.toUpperCase()
  const target = row.target_protocol?.toUpperCase()
  return target && target !== ingress ? ingress + ' → ' + target : ingress
}
