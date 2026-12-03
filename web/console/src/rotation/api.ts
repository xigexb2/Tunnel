export type RotationAction = 'cancel' | 'retry'

export type RotationResource = 'gateway_leaf' | 'gateway_policy' | 'pki_trust' | 'wrapping_key' | 'transport_token'

export function operationPath(id: string, resource: Exclude<RotationResource, 'gateway_policy'> | 'device', deviceId?: string, action = false) {
  const query = new URLSearchParams({ resource })
  if (deviceId) query.set('device_id', deviceId)
  return '/rotation-operations/' + encodeURIComponent(id) + (action ? '/actions?' : '?') + query.toString()
}

export type RotationCapability = {
  resource: RotationResource
  configured: boolean
  authorized: boolean
  reason: string | null
}

export type RotationCapabilities = {
  second_factor: 'totp'
  resources: RotationCapability[]
}

export function rotationBlocker(capabilities: RotationCapabilities | undefined, resource: RotationResource) {
  const entry = capabilities?.resources.find(item => item.resource === resource)
  if (!entry) return '暂时无法确认轮换权限，请刷新后重试'
  if (entry.configured && entry.authorized) return ''
  return entry.reason ?? (entry.authorized ? '请先配置轮换操作的动态验证码' : '当前账号无权执行此操作')
}

export function validVerificationCode(code: string) {
  return /^[0-9]{6}$/.test(code)
}

export type RotationOperation = {
  id: string
  status: string
  updated_at: number
  error: string | null
  can_cancel: boolean
  can_retry: boolean
}

export type DeviceOperation = RotationOperation & {
  source: 'manual' | 'automatic' | 'device_key'
  expected_generation: number
  target_generation: number
  old_fingerprint: string | null
  candidate_fingerprint: string | null
  created_at: number
  deadline: number
  drain_until: number | null
}

export type DevicePolicy = { enabled: boolean; renew_before_seconds: number; version: number; interval_seconds: number | null }
export type DeviceRevocation = { actor: string; revoked_at: number; generation: number; fingerprint: string | null }
export type DeviceRotation = {
  generation: number
  fingerprint: string | null
  expires_at: number | null
  next_at: number | null
  policy: DevicePolicy
  operations: DeviceOperation[]
  revocation: DeviceRevocation | null
}

export type GatewayOperation = RotationOperation & {
  expected_generation: string
  generation: string | null
  trigger: 'manual' | 'automatic'
  actor: string
  action: 'renew' | 'rekey'
  requested_at: number
}

export type GatewayPolicy = { enabled: boolean; interval_secs: number; version: number; next_at: number | null }
export type TransportTokenStatus = {
  mode: 'fixed' | 'ring'
  revision: string | null
  loaded_at: number
  previous_expires_at: number | null
  previous_state: 'absent' | 'accepting' | 'expired'
  reload_state: 'loaded' | 'invalid' | 'unreadable'
  previous_accepted: number
  previous_expired_rejected: number
  other_rejected: number
}
export type GatewayRotation = {
  active: { generation: string; host: string; not_before: number; expires_at: number }
  policy: GatewayPolicy
  operations: GatewayOperation[]
  transport_token: TransportTokenStatus
  capabilities: { resource: string; mode: string; reason: string }[]
}

const states: Record<string, [string, string]> = {
  queued: ['已排队', 'blue'],
  preparing: ['正在准备', 'blue'],
  waiting_external: ['等待部署证书文件', 'orange'],
  waiting_restart: ['等待重启', 'orange'],
  waiting_client: ['等待客户端上线', 'orange'],
  retry_wait: ['等待重试', 'orange'],
  verifying: ['等待确认', 'blue'],
  activating: ['正在切换', 'blue'],
  draining: ['等待旧连接结束', 'blue'],
  succeeded: ['已完成', 'green'],
  failed: ['失败', 'red'],
  cancelled: ['已取消', 'default'],
  needs_attention: ['需要手动处理', 'orange'],
}
export const stateLabel = (status: string) => Object.hasOwn(states, status) ? states[status]?.[0] : '未知状态'
export const stateColor = (status: string) => Object.hasOwn(states, status) ? states[status]?.[1] : 'default'
export const inProgress = (status: string) => [
  'queued', 'preparing', 'waiting_external', 'waiting_client', 'verifying', 'activating', 'draining',
].includes(status)

const date = new Intl.DateTimeFormat('zh-CN', {
  dateStyle: 'medium', timeStyle: 'medium', timeZone: 'Asia/Shanghai',
})
export const rotationTime = (value?: number | null) => value ? date.format(value * 1000) : '—'
export const secondsPerHour = 3600
const hours = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 4 })
export const rotationHours = (seconds: number) => hours.format(seconds / secondsPerHour) + ' 小时'

export function rotationInterval(value: number | null | undefined, maxHours: number) {
  if (value == null || !Number.isFinite(value) || value < 1 || value > maxHours) return undefined
  return Math.round(value * secondsPerHour)
}
export const brief = (value?: string | null) => value ? value.slice(0, 12) + '…' : '—'

export function lastSuccessfulRotation(operations: Pick<RotationOperation, 'status' | 'updated_at'>[]) {
  return operations.reduce((latest, operation) => operation.status === 'succeeded'
    ? Math.max(latest, operation.updated_at)
    : latest, 0)
}

export function newRequestId() {
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  bytes[6] = (bytes[6]! & 15) | 64
  bytes[8] = (bytes[8]! & 63) | 128
  const raw = Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('')
  return [raw.slice(0, 8), raw.slice(8, 12), raw.slice(12, 16), raw.slice(16, 20), raw.slice(20)].join('-')
}
