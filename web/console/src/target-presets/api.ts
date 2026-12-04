import { accountApi, projectRequest } from '../api'

export type TargetPresetAddress = { label: string; host: string }
export type TargetPresetPort = { label: string; port: number }
export type TargetPresets = { revision: number; addresses: TargetPresetAddress[]; ports: TargetPresetPort[] }

const path = '/target-presets'
const cacheDuration = 30_000
const snapshots = new WeakMap<AbortSignal, { value: TargetPresets; expiresAt: number }>()
const pending = new WeakMap<AbortSignal, Promise<TargetPresets>>()

function remember(scope: AbortSignal, value: TargetPresets): TargetPresets {
  scope.throwIfAborted()
  const cached = snapshots.get(scope)?.value
  const latest = cached && cached.revision > value.revision ? cached : value
  snapshots.set(scope, { value: latest, expiresAt: Date.now() + cacheDuration })
  return latest
}

export async function loadTargetPresets(signal?: AbortSignal): Promise<TargetPresets> {
  const scope = projectRequest().signal
  return remember(scope, await accountApi<TargetPresets>(path, 'GET', undefined, signal))
}

export async function saveTargetPresets(presets: TargetPresets, signal?: AbortSignal): Promise<TargetPresets> {
  const scope = projectRequest().signal
  return remember(scope, await accountApi<TargetPresets>(path, 'PUT', presets, signal))
}

export function targetPresetOptions(): Promise<TargetPresets> {
  const scope = projectRequest().signal
  const stored = snapshots.get(scope)
  if (stored && stored.expiresAt > Date.now()) return Promise.resolve(stored.value)
  const request = pending.get(scope)
  if (request) return request
  const started = loadTargetPresets().finally(() => pending.delete(scope))
  pending.set(scope, started)
  return started
}
