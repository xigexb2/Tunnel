import { api, type MappingConfigVersion, type MappingInput } from '../api'

export type MappingRevision = {
  revision: string
  operation_id: string | null
  action: string
  saved_at: number
  mapping: MappingInput
}

export type MappingVersions = {
  desired_revision: string
  applied_revision: string
  items: MappingRevision[]
}

export type MappingDisableMode = 'force' | 'drain'
type DisableResult = { enabled: boolean; operation_id: string; disable_mode: MappingDisableMode; drain_until?: number }

export const mappingResource = (path: string) => path.split('/').map(encodeURIComponent).join('/')

export const mappingVersions = (path: string, signal?: AbortSignal) =>
  api<MappingVersions>('/mapping-versions' + mappingResource(path), 'GET', undefined, signal)

export const rollbackMapping = (path: string, expected_revision: string, target_revision: string, signal?: AbortSignal) =>
  api<MappingConfigVersion>('/mapping-rollbacks' + mappingResource(path), 'POST', { expected_revision, target_revision }, signal)

export const disableMapping = (path: string, disable_mode: MappingDisableMode, drain_seconds?: number, signal?: AbortSignal) =>
  api<DisableResult>('/mappings' + mappingResource(path), 'PATCH', { enabled: false, disable_mode, drain_seconds }, signal)
