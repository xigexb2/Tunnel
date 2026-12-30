import type { MappingInput } from '../../api'
import type { VisitorMappingInput } from '../../generated/openapi'
import { computed, ref } from 'vue'
import { validPort } from './mapping-target'
import { FormInputError } from './mapping-submission'

export type VisitorSource = { device?: string; host: string; port?: number; gateway: string }
type MappingKind = MappingInput['kind']
export type VisitorMode = 'relay' | 'private' | 'direct'
type Transport = 'tcp' | 'udp'

function visitorSource(): VisitorSource {
  return { host: '127.0.0.1', gateway: '' }
}

export function mappingIngress(kind: MappingKind): Transport {
  return kind === 'udp' || kind === 'sudp' ? 'udp' : 'tcp'
}

function visitorMode(kind: MappingKind): VisitorMode {
  if (kind === 'xtcp') return 'direct'
  return kind === 'stcp' || kind === 'sudp' ? 'private' : 'relay'
}

function visitorKind(mode: VisitorMode, transport: Transport): MappingKind {
  if (mode === 'direct') return 'xtcp'
  if (mode === 'private') return transport === 'udp' ? 'sudp' : 'stcp'
  return transport
}

export function useVisitorMapping(mapping: Pick<MappingInput, 'kind'>) {
  const source = ref(visitorSource())
  const resetSource = () => { source.value = visitorSource() }
  const ingressProtocol = computed({
    get: () => mappingIngress(mapping.kind),
    set: (protocol: Transport) => {
      const mode = visitorMode(mapping.kind)
      mapping.kind = visitorKind(mode === 'direct' && protocol === 'udp' ? 'private' : mode, protocol)
    },
  })
  const accessMode = computed({
    get: () => visitorMode(mapping.kind),
    set: (mode: VisitorMode) => { mapping.kind = visitorKind(mode, ingressProtocol.value) },
  })
  return { source, resetSource, ingressProtocol, accessMode }
}

export function visitorEntry(mapping: MappingInput, source: VisitorSource): VisitorMappingInput {
  if (!source.device) throw new FormInputError('请选择来源客户端', 'visitor-source-client')
  if (source.device === mapping.provider) {
    throw new FormInputError('来源客户端和目标客户端不能相同，请重新选择来源', 'visitor-source-client')
  }
  if (!validPort(source.port)) throw new FormInputError('来源端监听端口须为 1 至 65535 的整数', 'visitor-source-port')
  const ip = source.host.trim().replace(/^\[(.+)\]$/, '$1')
  if (!ip) throw new FormInputError('请填写来源端监听 IP', 'visitor-source-host')
  const host = ip.includes(':') ? `[${ip}]` : ip
  return { mapping, device: source.device, listen: `${host}:${source.port}`, gateway_endpoint: source.gateway.trim() || undefined }
}
