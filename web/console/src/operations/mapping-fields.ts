import type { MappingRelay, RelayProtocol } from '../api'
import type { MappingDraftInput } from './mapping-editor/mapping-target'
import { comparableAdmission } from './mapping-editor/native-admission'

export type MappingType = 'native' | 'route' | 'visitor'

export const relayLabels: Record<RelayProtocol, string> = {
  tcp: 'TCP/TLS',
  kcp: 'KCP',
  quic: 'QUIC',
  websocket: 'WS 内层 TLS',
  wss: 'WSS',
  mqtt: 'MQTT 桥接',
}

const mappingFields: Array<[keyof MappingDraftInput, string]> = [
  ['label', '名称'], ['note', '备注'], ['kind', '协议'], ['provider', '提供端'],
  ['port', '端口'], ['target', '目标'], ['enabled', '启用状态'],
  ['business_protocols', '业务协议'], ['first_data_timeout_secs', '首包超时'], ['server_speaks_first', '允许目标先发数据'],
  ['apply_global_security_group', '应用全局安全组'], ['apply_client_security_group', '应用客户端安全组'],
  ['udp_policy', 'UDP 策略'], ['proxy_protocol', '转发来源地址'], ['relay_protocol', '工作中继'],
  ['relay_compression', '中继压缩'], ['target_protocol', '目标协议'],
  ['target_idle_ms', '连接空闲超时'], ['target_adapter', '请求格式'],
]

export function mappingChanges(previous: MappingDraftInput, desired: MappingDraftInput): string[] {
  const before = { ...previous, ...comparableAdmission(previous) }
  const after = { ...desired, ...comparableAdmission(desired) }
  return mappingFields.filter(([key]) => JSON.stringify(before[key] ?? null) !== JSON.stringify(after[key] ?? null))
    .map(([, label]) => label)
}

// 清单写入只携带映射配置，运行状态与版本由服务端生成。
export function mappingInput(mapping: MappingDraftInput): MappingDraftInput {
  return {
    path: mapping.path,
    label: mapping.label,
    note: mapping.note ?? '',
    kind: mapping.kind,
    provider: mapping.provider,
    port: mapping.port,
    business_protocols: mapping.port != null ? mapping.business_protocols : undefined,
    first_data_timeout_secs: mapping.port != null && mapping.kind === 'tcp' ? mapping.first_data_timeout_secs : undefined,
    server_speaks_first: mapping.port != null && mapping.kind === 'tcp' ? mapping.server_speaks_first : undefined,
    udp_policy: mapping.udp_policy,
    proxy_protocol: mapping.proxy_protocol,
    relay_protocol: mapping.relay_protocol ?? undefined,
    relay_compression: mapping.relay_compression ?? undefined,
    target: mapping.target,
    target_protocol: mapping.target_protocol,
    target_idle_ms: mapping.target_idle_ms,
    target_adapter: mapping.target_adapter,
    enabled: mapping.enabled,
    apply_global_security_group: mapping.apply_global_security_group ?? true,
    apply_client_security_group: mapping.apply_client_security_group ?? true,
  }
}

export function mappingCompressionText(mapping: MappingRelay): string {
  const selected = mapping.relay_compression
  const effective = mapping.effective_relay_compression
  const source = selected == null ? '继承提供端' : '映射指定'
  if (effective != null) return `${effective ? '开启' : '关闭'} · ${source}`
  return selected == null ? '继承提供端 · 待确认' : `${selected ? '开启' : '关闭'} · 待确认`
}

export function mappingRelayText(mapping: MappingRelay, multipleProviders = false): string {
  const { effective_relay_protocol: effective, relay_protocol: configured, relay_protocol_source: source } = mapping
  if (effective) return `${relayLabels[effective]} · ${source === 'mapping' ? '映射指定' : '继承提供端'}`
  if (configured) return `${relayLabels[configured]} · 映射指定，待确认`
  if (source !== 'provider') return '—'
  return multipleProviders ? '继承各提供端' : '继承提供端 · 待确认'
}
