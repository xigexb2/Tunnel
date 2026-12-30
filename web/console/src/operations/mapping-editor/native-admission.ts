/**
 * 管理原生映射的业务协议选项、首包限制与配置回显
 *
 * 创建时间：2026-12-30T12:06:37+08:00
 * 版本：0.0.9
 * 作者：xigexb
 */
import type { MappingInput } from '../../api'

export type BusinessProtocols = NonNullable<MappingInput['business_protocols']>
export type Ingress = 'tcp' | 'udp'

/** 与服务端缺省值保持一致，单位为秒 */
export const defaultFirstDataTimeout = 10

/** 同一传输协议下，任一勾选项匹配即可放行 */
export const businessOptions = {
  tcp: [{ value: 'http', label: 'HTTP' }, { value: 'mqtt', label: 'MQTT' }],
  udp: [{ value: 'http3', label: 'HTTP/3' }, { value: 'quic', label: 'QUIC' }],
} satisfies Record<Ingress, { value: BusinessProtocols[number]; label: string }[]>

/** 仅支持同协议转发，UDP 还需要连续复用同一个来源会话 */
export function protocolRestriction(crossProtocol: boolean, perRequest: boolean): string {
  if (crossProtocol) return '筛选业务协议需要入口协议与目标协议一致'
  if (perRequest) return '筛选业务协议需要按来源复用 UDP 会话'
  return ''
}

/** 列表、详情与历史版本共用协议显示名称 */
export function businessProtocolText(mapping: MappingInput): string {
  const options = mapping.kind === 'udp' ? businessOptions.udp : businessOptions.tcp
  return mapping.business_protocols?.map(name => options.find(item => item.value === name)?.label ?? name).join('、') || '不筛选'
}

/** 允许目标先发数据时，网关不会等待访问方发来首包 */
export function firstDataText(mapping: MappingInput): string {
  if (mapping.server_speaks_first) return '允许目标先发数据，不等待访问方首包'
  return `${mapping.first_data_timeout_secs ?? defaultFirstDataTimeout} 秒`
}
