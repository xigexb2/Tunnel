export type ByteRate = { bytes_per_second: number; burst_bytes: number }
export type BandwidthDirection = 'ingress' | 'egress'
export type DirectionRates = Record<BandwidthDirection, ByteRate | null>
export type RateDraft = { enabled: boolean; rate: number | null; burst: number | null }

export const bandwidthFields = { ingress: '入向', egress: '出向' } as const
export const maxRate = 2 ** 40
export const minBurst = 65507
export const maxBurst = 16 * 1024 * 1024

export function rateDraft(rate?: ByteRate | null): RateDraft {
  return { enabled: Boolean(rate), rate: rate?.bytes_per_second ?? 1024 * 1024, burst: rate?.burst_bytes ?? 64 * 1024 }
}

export function rateChanged(draft: RateDraft, saved?: ByteRate | null) {
  if (!draft.enabled || !saved) return draft.enabled !== Boolean(saved)
  return draft.rate !== saved.bytes_per_second || draft.burst !== saved.burst_bytes
}

export function describeRate(rate?: ByteRate | null, whenUnset = '不限速') {
  if (!rate) return whenUnset
  return `${formatByteRate(rate.bytes_per_second)}（突发 ${formatBytes(rate.burst_bytes)}）`
}

export function readRate({ enabled, rate, burst }: RateDraft, label: string): ByteRate | null {
  if (!enabled) return null
  if (rate == null) throw new Error(`请填写${label}速率。`)
  if (!Number.isInteger(rate) || rate < 1 || rate > maxRate) {
    throw new Error(`${label}速率须为 1 字节/秒至 1 TiB/s 范围内的整数。`)
  }
  if (burst == null) throw new Error(`请填写${label}突发容量。`)
  if (!Number.isInteger(burst) || burst < minBurst || burst > maxBurst) {
    throw new Error(`${label}突发容量须为 65,507 字节至 16 MiB 范围内的整数。`)
  }
  return { bytes_per_second: rate, burst_bytes: burst }
}
import { formatByteRate, formatBytes } from '../display/quantities'
