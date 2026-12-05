import { api } from '../../api'
import { credentialApi } from '../../accounts/credential-api'
import type { Verification } from '../../accounts/verification'

const base = '/system/backup'

export type BackupStorage = 'local' | 's3'
export type BackupStatus = 'running' | 'completed' | 'failed'

export interface S3Location {
  endpoint: string
  region: string
  bucket: string
  prefix: string
  access_key_id: string
  path_style: boolean
}

export type S3View = S3Location & { secret_configured: boolean }
export type S3Input = S3Location & { secret_access_key?: string }

export interface Schedule {
  enabled: boolean
  hour: number
  minute: number
  timezone: string
  retention_days: number
}

export interface StorageInput {
  storage: BackupStorage
  s3: S3Input | null
}

export interface BackupSettings extends Schedule {
  storage: BackupStorage
  s3: S3View | null
}

export type BackupSettingsUpdate = ({ section: 'schedule' } & Schedule) | ({ section: 'storage' } & StorageInput)

export interface BackupRecord {
  id: string
  filename: string
  created_at: number
  size: number
  storage: BackupStorage
  trigger: 'manual' | 'scheduled'
  status: BackupStatus
  error?: string | null
}

interface BackupJob {
  id: string
  status: BackupStatus
  error?: string | null
}

export interface BackupState {
  settings: BackupSettings
  records: BackupRecord[]
  restore: BackupJob | null
}

export function loadBackup(signal: AbortSignal) {
  return api<BackupState>(base, 'GET', undefined, signal)
}

export function saveBackup(input: BackupSettingsUpdate, signal: AbortSignal) {
  return credentialApi<BackupSettings>(base + '/settings', 'POST', input, signal)
}

export function testBackup(s3: S3Input, signal: AbortSignal) {
  return credentialApi(base + '/test', 'POST', { s3 }, signal, 190_000)
}

export function createBackup(signal: AbortSignal) {
  return api(base + '/records', 'POST', {}, signal)
}

function recordPath(id: string) {
  return base + '/records/' + encodeURIComponent(id)
}

export function downloadBackup(id: string) {
  return '/api/v1' + recordPath(id) + '/download'
}

export function deleteBackup(id: string, signal: AbortSignal) {
  return api(recordPath(id), 'DELETE', undefined, signal)
}

export function restoreBackup(id: string, verification: Verification, signal: AbortSignal) {
  return credentialApi<BackupJob>(recordPath(id) + '/restore', 'POST', verification, signal)
}
