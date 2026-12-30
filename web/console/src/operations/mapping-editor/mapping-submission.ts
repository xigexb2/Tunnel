import { SERVER_PROVIDER } from '../server-provider'
import { businessOptions, comparableProtocols, protocolRestriction } from './native-admission'
import { targetAuthority, targetHost, targetSettings, validPort, webProtocol, websocketProtocol, type MappingDraftInput, type TargetAdapter,
  type TargetAddress, type TargetProtocol } from './mapping-target'

export class FormInputError extends Error {
  constructor(message: string, readonly inputId: string) {
    super(message)
  }
}

function normalizePath(value: string, label: string) {
  const input = value.trim()
  if (!input) throw new FormInputError('请填写' + label, 'mapping-path')
  const path = input.startsWith('/') ? input : '/' + input
  if (path.length > 128) throw new FormInputError(label + '太长，请缩短后再保存', 'mapping-path')
  if (!/^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(path)) {
    throw new FormInputError(label + '的每一段只能用英文字母、数字、短横线或下划线', 'mapping-path')
  }
  if (path === '/_xigexb' || path.startsWith('/_xigexb/')) {
    throw new FormInputError(label + '已被系统保留，请换一个', 'mapping-path')
  }
  return path
}

type UdpPolicy = NonNullable<MappingDraftInput['udp_policy']>

type MappingOptions = {
  native: boolean
  appliedProtocols?: MappingDraftInput['business_protocols']
  allowedPorts?: readonly (readonly number[])[]
  ingress: 'tcp' | 'udp'
  protocol: TargetProtocol
  idleMs?: number
  adapter: TargetAdapter
  udpPolicy?: UdpPolicy
}

/** 校验当前入口的协议白名单，隐藏字段不得改变其他入口的转发行为 */
function nativeAdmission(mapping: MappingDraftInput, options: MappingOptions, direct: boolean) {
  const { ingress } = options
  const protocols = mapping.business_protocols ?? []
  const crossProtocol = !direct && ingress !== options.protocol
  const restriction = protocolRestriction(crossProtocol, Boolean(options.udpPolicy))
  if (restriction && protocols.length) {
    throw new FormInputError(restriction + '，请调整配置或取消勾选', 'mapping-business-protocols')
  }
  const supported = businessOptions[ingress]
  if (protocols.some(name => !supported.has(name))) {
    throw new FormInputError('业务协议与入口不匹配，请重新选择', 'mapping-business-protocols')
  }
  const selected = new Set(protocols)
  if (selected.size !== protocols.length) {
    throw new FormInputError('业务协议不能重复，请重新选择', 'mapping-business-protocols')
  }
  // 仅调整勾选顺序并修改其他配置时，保留原协议顺序，避免产生无意义的版本差异。
  const applied = options.appliedProtocols
  const ordered = applied && applied.length === selected.size && applied.every(name => selected.has(name)) ? applied : protocols
  const settings: Pick<MappingDraftInput, 'business_protocols' | 'first_data_timeout_secs' | 'server_speaks_first'> = {
    business_protocols: [...ordered],
  }
  if (ingress === 'tcp') {
    if (mapping.server_speaks_first) {
      if (crossProtocol || protocols.length) {
        throw new FormInputError('允许目标先发数据需要 TCP 目标且不筛选业务协议', 'mapping-server-first')
      }
      settings.server_speaks_first = true
    }
    // 目标可以先发问候语，但访问方仍需在配置时限内发送首字节。
    const seconds = mapping.first_data_timeout_secs
    if (seconds == null || !Number.isInteger(seconds) || seconds < 1 || seconds > 120) {
      throw new FormInputError('首包超时须为 1 至 120 秒的整数', 'mapping-first-data-timeout')
    }
    settings.first_data_timeout_secs = seconds
  }
  return settings
}

export function mappingSubmission(mapping: MappingDraftInput, target: TargetAddress, options: MappingOptions): MappingDraftInput {
  const label = mapping.label.trim()
  if (!label) throw new FormInputError('请填写名称', 'mapping-label')
  if (/\p{Cc}/u.test(label)) throw new FormInputError('名称不能包含控制字符', 'mapping-label')
  if (new TextEncoder().encode(label).length > 120) throw new FormInputError('名称太长，请缩短后再保存', 'mapping-label')
  const note = mapping.note?.trim() ?? ''
  if (new TextEncoder().encode(note).length > 360 || /\p{Cc}/u.test(note)) throw new FormInputError('备注最多 360 字节，且不能包含控制字符', 'mapping-note')
  const path = normalizePath(mapping.path, options.native ? '映射标识' : '映射路径')
  if (!mapping.provider || (!options.native && mapping.provider === SERVER_PROVIDER)) {
    throw new FormInputError(options.native ? '请选择服务器直连或目标客户端' : '请选择目标客户端', 'mapping-provider')
  }
  const port = mapping.port ?? undefined
  if (options.native && !validPort(port)) throw new FormInputError('请选择监听端口', 'mapping-port')
  if (options.native && port !== undefined && options.allowedPorts
    && !options.allowedPorts.some(([first = 1, last = 0]) => first <= port && port <= last)) {
    throw new FormInputError('这个端口不在可用范围内，请重新选择监听端口', 'mapping-port')
  }
  if (!target.host.trim()) throw new FormInputError('请填写目的地址', 'mapping-target-host')
  try {
    targetHost(target.host, true)
  } catch {
    throw new FormInputError('目的地址格式不正确，请填写域名或 IP 地址', 'mapping-target-host')
  }
  if (!validPort(target.port)) throw new FormInputError('目的端口须为 1 至 65535 的整数', 'mapping-target-port')
  const payload: MappingDraftInput = {
    label, note, path, kind: mapping.kind, provider: mapping.provider, target: targetAuthority(target), enabled: mapping.enabled,
    apply_global_security_group: mapping.apply_global_security_group ?? true,
    apply_client_security_group: mapping.apply_client_security_group ?? true,
  }
  // 切换直连后保留可切回的客户端草稿，但不提交中继和协议转换参数。
  const direct = mapping.provider === SERVER_PROVIDER
  if (!direct) {
    payload.relay_protocol = mapping.relay_protocol ?? undefined
    payload.relay_compression = mapping.relay_compression ?? undefined
  }
  if (options.native) {
    payload.port = port
    Object.assign(payload, nativeAdmission(mapping, options, direct))
    if ((direct || mapping.kind === options.protocol) && mapping.proxy_protocol
      && (mapping.kind === 'tcp' || mapping.proxy_protocol === 'v2')) payload.proxy_protocol = mapping.proxy_protocol
  }
  if (options.udpPolicy) {
    const { responses, timeout_ms } = options.udpPolicy
    if (!Number.isInteger(responses) || responses < 0 || responses > 1024) {
      throw new FormInputError('最多响应次数须为 0 至 1024 的整数', 'mapping-udp-responses')
    }
    if (!Number.isInteger(timeout_ms) || timeout_ms < 0 || timeout_ms > 60000) {
      throw new FormInputError('响应超时须为 0 至 60000 毫秒', 'mapping-udp-timeout')
    }
    payload.udp_policy = { responses, timeout_ms }
  }
  return direct ? payload : Object.assign(payload, targetSettings(options.ingress, options.protocol, options.idleMs, options.adapter))
}

export function mappingDraftValue(mapping: MappingDraftInput, target: TargetAddress, options: MappingOptions) {
  try {
    const draft = mappingSubmission(mapping, target, options)
    if (options.native) draft.business_protocols = comparableProtocols(draft.business_protocols)
    return draft
  } catch {
    // 新建或无效草稿也保留有效输入，跳过当前不可提交的隐藏字段。
    const path = mapping.path.trim()
    const { adapter, ingress, protocol, native } = options
    const web = webProtocol(protocol)
    const socket = websocketProtocol(protocol)
    return {
      label: mapping.label.trim(), note: mapping.note?.trim() ?? '', path: path && !path.startsWith('/') ? '/' + path : path,
      kind: mapping.kind, provider: mapping.provider, enabled: mapping.enabled,
      apply_global_security_group: mapping.apply_global_security_group ?? true,
      apply_client_security_group: mapping.apply_client_security_group ?? true,
      targetHost: target.host.trim().replace(/^\[(.+)\]$/, '$1'), targetPort: target.port,
      port: native ? mapping.port ?? undefined : undefined,
      business_protocols: native ? comparableProtocols(mapping.business_protocols) : undefined,
      server_speaks_first: native && ingress === 'tcp' ? mapping.server_speaks_first : undefined,
      first_data_timeout_secs: native && ingress === 'tcp' ? mapping.first_data_timeout_secs : undefined,
      proxy_protocol: native && mapping.kind === protocol ? mapping.proxy_protocol ?? undefined : undefined,
      relay_protocol: mapping.relay_protocol ?? undefined, relay_compression: mapping.relay_compression ?? undefined,
      target_protocol: protocol, udp_policy: options.udpPolicy,
      target_idle_ms: ingress === 'udp' && protocol === 'tcp' ? options.idleMs : undefined,
      target_adapter: web || socket ? {
        path: adapter.path.trim() || '/',
        method: web ? adapter.method : 'GET',
        encoding: web ? adapter.encoding : 'raw',
        key: web && adapter.encoding !== 'raw' ? adapter.key?.trim() : undefined,
        request_headers: adapter.request_headers?.map(rule => ({
          name: rule.name.trim().toLowerCase(), source: rule.source,
          value: rule.source === 'request_header' ? rule.value?.trim().toLowerCase()
            : rule.source === 'fixed' ? rule.value ?? '' : undefined,
        })) ?? [],
      } : undefined,
    }
  }
}
