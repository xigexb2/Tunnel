import type { MappingInput } from '../../api'
import type { VisitorMappingInput } from '../../generated/openapi'
import { computed, ref } from 'vue'
import { validPort } from './mapping-target'

export type VisitorSource = { device?: string; host: string; port?: number; gateway: string }
type MappingKind = MappingInput['kind']
type VisitorMode = 'relay' | 'private' | 'direct'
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
  if (!source.device || source.device === mapping.provider) throw new Error('请选择不同的来源客户端和目标客户端')
  if (!validPort(source.port)) throw new Error('请输入 1 至 65535 的来源端监听端口')
  const ip = source.host.trim().replace(/^\[(.+)\]$/, '$1')
  if (!ip) throw new Error('请填写来源端监听 IP')
  const host = ip.includes(':') ? `[${ip}]` : ip
  return { mapping, device: source.device, listen: `${host}:${source.port}`, gateway_endpoint: source.gateway.trim() || undefined }
}
