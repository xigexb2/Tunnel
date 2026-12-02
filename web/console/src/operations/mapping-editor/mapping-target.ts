import type { MappingInput } from '../../api'
import type { TargetAdapter, TargetProtocol } from '../../generated/openapi'

export type { TargetAdapter, TargetProtocol }
export const targetProtocols: readonly TargetProtocol[] = ['tcp', 'udp', 'http', 'https', 'ws', 'wss']
export type MappingDraftInput = MappingInput
export type TargetAddress = { host: string; port?: number }

export function splitTarget(target: string): TargetAddress {
  const separator = target.lastIndexOf(':')
  if (separator < 0) return { host: target }
  return { host: target.slice(0, separator).replace(/^\[|\]$/g, ''), port: Number(target.slice(separator + 1)) || undefined }
}

export function validPort(port: number | undefined): port is number {
  return typeof port === 'number' && Number.isInteger(port) && port > 0 && port <= 65535
}

export function targetAuthority({ host, port }: TargetAddress): string {
  const name = host.trim().replace(/^\[|\]$/g, '')
  if (!name || /[\s\[\]/\\?#@]/.test(name) || !validPort(port)) {
    throw new Error('请输入有效的目的地址和端口')
  }
  try {
    new URL('http://' + (name.includes(':') ? '[' + name + ']' : name) + ':' + port)
  } catch {
    throw new Error('目的地址须为有效的域名、IPv4 或 IPv6 地址')
  }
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
    const path = adapter.path.trim() || '/'
    if (!path.startsWith('/') || path.startsWith('//') || /[^\x21-\x7e]|[\\#]/.test(path) || path.length > 1024) {
      throw new Error('请求路径须以 / 开头，且不能包含空白、反斜线或片段')
    }
    if (websocketProtocol(target)) {
      output.target_adapter = { path, method: 'GET', encoding: 'raw' }
    } else {
      const key = adapter.key?.trim()
      if (adapter.encoding !== 'raw' && (!key || !/^[A-Za-z0-9_.-]{1,64}$/.test(key))) {
        throw new Error('参数名须为 1 至 64 个英文字母、数字、下划线、短横线或点')
      }
      output.target_adapter = { path, method: adapter.method, encoding: adapter.encoding, ...(adapter.encoding === 'raw' ? {} : { key }) }
    }
  }
  return output
}

export function mappingProtocol(row: MappingDraftInput): string {
  const ingress = row.kind.toUpperCase()
  const target = row.target_protocol?.toUpperCase()
  return target && target !== ingress ? ingress + ' → ' + target : ingress
}
