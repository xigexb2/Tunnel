/**
 * 校验中微子入口、凭据、TLS 材料和业务映射表单。
 * 创建时间：2026-12-11T22:30:15+08:00
 * 版本：0.0.1
 * 作者：xigexb
 */
import { validPort } from '../operations/mapping-editor/mapping-target'
import { validAddress } from '../security/source-rules'
import type { NeutrinoCompatUpdate, NeutrinoCredential, NeutrinoMapping } from './api'

/** 管理 API 对凭据行、映射和单个 PEM 的容量限制。 */
export const maxCredentialRows = 1024
export const maxMappings = 512
export const maxPemBytes = 64 * 1024

/** 默认 UDP 映射等待一个响应，时限为 5000 毫秒。 */
export const udpDefaults = { udp_responses: 1, udp_timeout_ms: 5000 }

/** 用 UTF-8 字节数校验服务端的文本与请求容量。 */
const encoder = new TextEncoder()

/** 返回规范化的监听地址，端口必须在 1 至 65535 之间。 */
export function neutrinoListen(input: string, name: string): string {
  const value = input.trim()
  const match = /^(?:\[([0-9a-f:.]+)(?:%(\d+))?\]|(\d+\.\d+\.\d+\.\d+)):(\d+)$/i.exec(value)
  if (!match || !validAddress(match[1] ?? match[3]) || !validPort(Number(match[4]))
    || (match[2] !== undefined && Number(match[2]) > 0xffff_ffff)) {
    throw new Error(`${name}须填写有效的 IP 和 1 至 65535 的端口，例如 0.0.0.0:9655 或 [::]:9655。`)
  }
  return value
}

/** 约束协议字段，避免发送认证帧无法表示的分隔符及控制字符。 */
function checkedText(value: string, label: string, optional = false) {
  const bytes = encoder.encode(value)
  const tooLong = bytes.byteLength > 256
  bytes.fill(0)
  if ((!optional && !value) || tooLong || /[,\p{Cc}]/u.test(value)) {
    throw new Error(`${label}须${optional ? '' : '填写'}使用最多 256 字节的值，且不能包含逗号或控制字符。`)
  }
  return value
}

/** 整理并验证完整凭据集合，保证同一个 license 只关联一个提供端。 */
export function checkedCredentials(rows: NeutrinoCredential[]): NeutrinoCredential[] {
  if (!rows.length || rows.length > maxCredentialRows) throw new Error(`请填写 1 至 ${maxCredentialRows} 条凭据。`)
  const providers = new Map<string, string>()
  return rows.map((row, index) => {
    const prefix = `第 ${index + 1} 条凭据的`
    const license_key = checkedText(row.license_key.trim(), `${prefix} License Key`)
    const client_id = checkedText(row.client_id.trim(), `${prefix}客户端 ID`, true)
    const provider_id = checkedText(row.provider_id.trim(), `${prefix}提供端 ID`)
    const associated = providers.get(license_key)
    if (associated !== undefined && associated !== provider_id) {
      throw new Error(`第 ${index + 1} 条凭据的 License Key 已关联其他提供端。`)
    }
    providers.set(license_key, provider_id)
    return { license_key, client_id, provider_id }
  })
}

/** 校验单项 PEM 的大小和类型，完整解析与证书链校验由管理 API 完成。 */
export function checkedPem(input: string, kind: 'cert' | 'key'): string {
  const value = input.trim()
  const label = kind === 'cert' ? '证书链' : '私钥'
  const marker = kind === 'cert'
    ? /-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/
    : /-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----[\s\S]+-----END \1-----/
  const bytes = encoder.encode(value)
  const tooLong = bytes.byteLength > maxPemBytes
  bytes.fill(0)
  if (tooLong) throw new Error(`${label}不能超过 64 KiB。`)
  if (!marker.test(value)) throw new Error(`请提供有效的 PEM ${label}。`)
  return value
}

/** 校验一条映射，TCP 的上游目标字段不支持 IPv6。 */
export function checkedMapping(row: NeutrinoMapping, peers: NeutrinoMapping[]): NeutrinoMapping {
  const provider_id = row.provider_id.trim()
  if (!provider_id) throw new Error('请填写提供端 ID。')
  if (!validPort(row.listen_port) || !validPort(row.target_port)) {
    throw new Error('业务端口和目标端口须为 1 至 65535 的整数。')
  }
  if (peers.some(peer => peer.protocol === row.protocol && peer.listen_port === row.listen_port)) {
    throw new Error('该协议下的业务端口已用于其他映射。')
  }
  const target_host = row.target_host.trim().replace(/^\[(.+)\]$/, '$1')
  if (!/^[a-z0-9._-]{1,253}$/i.test(target_host)
    && !(row.protocol === 'udp' && target_host.includes(':') && validAddress(target_host))) {
    throw new Error(row.protocol === 'tcp' ? 'TCP 目标主机须为域名或 IPv4 地址。' : 'UDP 目标主机须为域名、IPv4 或 IPv6 地址。')
  }
  const result = { provider_id, protocol: row.protocol, listen_port: row.listen_port, target_host, target_port: row.target_port }
  if (row.protocol === 'tcp') return result
  const udp_responses = row.udp_responses ?? udpDefaults.udp_responses
  const udp_timeout_ms = row.udp_timeout_ms ?? udpDefaults.udp_timeout_ms
  if (!Number.isInteger(udp_responses) || udp_responses < 0 || udp_responses > 64
    || !Number.isInteger(udp_timeout_ms) || udp_timeout_ms < 0 || udp_timeout_ms > 60000) {
    throw new Error('UDP 响应数须为 0 至 64，响应超时须为 0 至 60000 毫秒。')
  }
  return { ...result, udp_responses, udp_timeout_ms }
}

/** 提交前检查完整加密请求的明文上限，检查完成后清理临时字节。 */
export function checkNeutrinoPayload(input: NeutrinoCompatUpdate) {
  const bytes = encoder.encode(JSON.stringify(input))
  const tooLong = bytes.byteLength > 512 * 1024
  bytes.fill(0)
  if (tooLong) throw new Error('设置超过 512 KiB，请减少凭据、映射或证书链的内容。')
}
