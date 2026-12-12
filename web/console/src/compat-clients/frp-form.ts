/**
 * FRP 表单草稿及保存前转换，保留端口区间和凭据的更新语义。
 *
 * 创建时间：2026-12-11T22:29:52+08:00
 * 版本：0.0.1
 * 作者：xigexb
 */
import type { FrpCompatSettings, FrpCompatUpdate } from './api'

/** 各入口的协议和可选监听地址。 */
export const frpListeners = [
  { key: 'control', label: '控制监听地址（TCP）' },
  { key: 'http', label: 'HTTP 监听地址' },
  { key: 'https', label: 'HTTPS 监听地址' },
  { key: 'tcpmux', label: 'TCPMUX 监听地址' },
  { key: 'kcp', label: '旧版独立 KCP 地址（清空后关闭）' },
  { key: 'quic', label: 'QUIC 监听地址（UDP）' },
] as const

/** 认证与 TLS 接受的材料类型及各自的字节上限。 */
export const frpCredentials = [
  { key: 'auth_token', label: 'FRP Token', kind: 'token', maxBytes: 4096 },
  { key: 'auth_oidc_json', label: 'OIDC 策略（JSON）', kind: 'json', maxBytes: 262144 },
  { key: 'tls_cert_pem', label: '服务端证书链（PEM）', kind: 'certificate', maxBytes: 65536 },
  { key: 'tls_key_pem', label: '服务端私钥（PEM）', kind: 'key', maxBytes: 65536 },
  { key: 'tls_trusted_ca_pem', label: '客户端证书信任 CA（PEM）', kind: 'certificate', maxBytes: 65536 },
] as const

export type FrpCredential = typeof frpCredentials[number]
export type FrpRevealableCredential = Exclude<FrpCredential, { key: 'tls_key_pem' }>
type FrpCredentialKey = FrpCredential['key']
export type FrpSecretEdits = Pick<FrpCompatUpdate, FrpCredentialKey>
type FrpDraft = Omit<FrpCompatUpdate, FrpCredentialKey | 'allow_ports'> & { allow_ports: string }

/** 创建独立草稿，只保留更新接口接收的公开字段。 */
export function createFrpDraft(settings: FrpCompatSettings): FrpDraft {
  const {
    revision, enabled, control, legacy_tcp_listener, http, https, tcpmux, kcp, quic, wire_protocol, subdomain_host,
    allow_port_groups, allow_ports, auth_oidc_subject, auth_heartbeats, auth_new_work_conns,
    tcp_mux, tls_force, tcpmux_passthrough, heartbeat_timeout_secs,
  } = settings
  return {
    revision, enabled, control, legacy_tcp_listener, http, https, tcpmux, kcp, quic, wire_protocol, subdomain_host,
    allow_port_groups: [...allow_port_groups], allow_ports: allow_ports.join('\n'),
    auth_oidc_subject, auth_heartbeats, auth_new_work_conns, tcp_mux, tls_force,
    tcpmux_passthrough, heartbeat_timeout_secs,
  }
}

/** 逐项校验并规范化单端口和闭区间，无需展开区间。 */
export function parseFrpPorts(input: string): string[] {
  const entries = input.trim().replace(/\s*-\s*/g, '-').split(/[\s,，]+/).filter(Boolean)
  const normalized = new Set<string>()
  for (const entry of entries) {
    const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(entry)
    const first = Number(match?.[1])
    const last = Number(match?.[2] ?? match?.[1])
    if (!match || first < 1 || last < first || last > 65535) {
      throw new Error('请输入 1 至 65535 的端口或闭区间，区间结束端口须大于或等于起始端口。')
    }
    normalized.add(first === last ? String(first) : `${first}-${last}`)
  }
  if (normalized.size > 512) throw new Error('端口和区间最多可填写 512 项。')
  return [...normalized]
}

/** 校验文本材料的大小与基本格式，证书和密钥的解析由服务端完成。 */
export function validateFrpCredential(field: FrpCredential, value: string) {
  if (!value.trim()) return `请输入${field.label}。`
  if (new TextEncoder().encode(value).length > field.maxBytes) {
    return `${field.label}不能超过 ${field.maxBytes / 1024} KiB。`
  }
  if (field.kind === 'json') {
    try {
      const policy: unknown = JSON.parse(value)
      if (typeof policy === 'object' && policy !== null && !Array.isArray(policy)) return
    } catch {
      // 使用统一提示，避免解析器错误回显输入。
    }
    return '请输入有效的 OIDC 策略 JSON 对象。'
  }
  if (field.kind === 'certificate' && !value.includes('-----BEGIN CERTIFICATE-----')) return '请选择 PEM 证书文件。'
  if (field.kind === 'key' && !/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(value)) return '请选择 PEM 私钥文件。'
}

/** 转换可空输入，保留凭据字段的省略、清除和替换三种状态。 */
export function createFrpUpdate(draft: FrpDraft, ports: string[], secrets: FrpSecretEdits): FrpCompatUpdate {
  const input = { ...draft, allow_ports: ports, ...secrets }
  for (const { key } of frpListeners) {
    if (key === 'control') input.control = input.control.trim()
    else input[key] = input[key]?.trim() || null
  }
  input.subdomain_host = input.subdomain_host?.trim() || null
  input.auth_oidc_subject = input.auth_oidc_subject?.trim() || null
  return input
}
