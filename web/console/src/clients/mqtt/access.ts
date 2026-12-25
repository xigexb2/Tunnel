import { api } from '../../api'
import type { ClientAccess, ClientAccessInput, MqttProfileSummary } from '../../generated/openapi'
import { clientLabelError } from '../client-label'
import type { ClientType } from '../client-types'

type Authentication = Extract<ClientAccess, { type: 'mqtt' }>['authentication']

export type AccessDraft = {
  type: ClientAccess['type']
  profileId?: string
  authentication: Authentication
  credentialRef: string
}

export function defaultAccess(): AccessDraft {
  return { type: 'direct', authentication: 'independent', credentialRef: '' }
}

export function mqttProfiles(signal: AbortSignal) {
  return api<MqttProfileSummary[]>('/mqtt-profiles', 'GET', undefined, signal)
}

function clientAccessInput(draft: AccessDraft): ClientAccessInput | undefined {
  if (draft.type === 'direct') return undefined
  if (!draft.profileId) throw new Error('请选择 MQTT 接入配置')
  const access = { type: 'mqtt' as const, profile_id: draft.profileId }
  if (draft.authentication === 'shared') return { ...access, authentication: 'shared' }
  const credentialRef = draft.credentialRef.trim()
  if (!credentialRef) throw new Error('请输入客户端凭据引用')
  if (!/^[a-z0-9_-]{1,80}$/.test(credentialRef)) throw new Error('凭据引用须为 1 至 80 位小写字母、数字、短横线或下划线')
  return { ...access, authentication: 'independent', credential_ref: credentialRef }
}

export async function createClient(draft: { label: string; note?: string; apply_global_security_group?: boolean; client_type: ClientType; access: AccessDraft }, signal?: AbortSignal) {
  const label = draft.label.trim()
  const error = clientLabelError(label)
  if (error) throw new Error(error)
  const clientType = draft.client_type
  const access = clientType === 'native' ? clientAccessInput(draft.access) : undefined
  const { id } = await api<{ id: string }>('/clients', 'POST', {
    label, note: draft.note?.trim() ?? '', apply_global_security_group: draft.apply_global_security_group ?? true, client_type: clientType, access,
  }, signal)
  return { id, label, note: draft.note?.trim() ?? '', apply_global_security_group: draft.apply_global_security_group ?? true, client_type: clientType, mqtt: access?.type === 'mqtt' }
}
