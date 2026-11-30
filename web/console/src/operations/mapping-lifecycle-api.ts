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

export const disableMapping = (path: string, expected_revision: string, disable_mode: MappingDisableMode,
  drain_seconds?: number, signal?: AbortSignal) =>
  api<DisableResult>('/mappings' + mappingResource(path), 'PATCH', {
    enabled: false, expected_revision, disable_mode, drain_seconds,
  }, signal)

export const mappingBatchLimit = 20

export type MappingBatchEntry = { path: string; expected_revision: string }
export type MappingBatchResult = {
  path: string
  status: 'applied' | 'pending' | 'failed'
  operation_id?: string | null
  drain_until?: number | null
  status_code?: number
  error?: string
}

export const toggleMappingBatch = (enabled: boolean, mappings: MappingBatchEntry[],
  mode?: MappingDisableMode, seconds?: number, signal?: AbortSignal) =>
  api<{ items: MappingBatchResult[] }>('/mapping-actions/batch', 'POST', {
    enabled, mappings, disable_mode: mode, drain_seconds: seconds,
  }, signal)

export type MappingDeletePreview = {
  path: string
  label: string
  kind: string
  port: number | null
  listening: boolean
  active_sessions: number
  visitor_entries: number
  expected_revision: string
  expected_applied_revision: string
}

export const previewMappingDelete = (path: string, signal?: AbortSignal) =>
  api<MappingDeletePreview>('/mapping-actions/delete-preview' + mappingResource(path), 'GET', undefined, signal)

export function deleteMapping(preview: MappingDeletePreview, signal?: AbortSignal) {
  const query = new URLSearchParams({
    expected_revision: preview.expected_revision,
    expected_applied_revision: preview.expected_applied_revision,
  })
  return api<{ deleted: boolean; operation_id: string | null }>(
    '/mappings' + mappingResource(preview.path) + '?' + query, 'DELETE', undefined, signal,
  )
}
