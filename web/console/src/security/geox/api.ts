import { api } from '../../api'

export const geoFiles = [
  { key: 'geoip', name: 'GeoIP', filename: 'geoip.dat', purpose: 'IP 地区规则' },
  { key: 'geosite', name: 'GeoSite', filename: 'geosite.dat', purpose: '域名分类数据' },
  { key: 'mmdb', name: '国家与地区', filename: 'country.mmdb', purpose: 'IP 国家或地区查询' },
  { key: 'asn', name: 'ASN', filename: 'GeoLite2-ASN.mmdb', purpose: 'IP 所属网络查询' },
] as const

export type GeoFile = typeof geoFiles[number]['key']
export type GeoSettings = {
  enabled: boolean
  auto_update: boolean
  update_interval_minutes: number
  urls: Record<GeoFile, string>
  proxy_id: string | null
}
export type GeoStatus = {
  updating: boolean
  ready: boolean
  last_success_at: number | null
  last_attempt_at: number | null
  error: string | null
}
export type GeoResponse = { settings: GeoSettings; defaults: GeoSettings; status: GeoStatus }

export function getGeoSettings(signal?: AbortSignal) {
  return api<GeoResponse>('/geox', 'GET', undefined, signal)
}

export function saveGeoSettings(settings: GeoSettings, signal?: AbortSignal) {
  return api<GeoResponse>('/geox', 'PUT', settings, signal)
}

export function updateGeoData(signal?: AbortSignal) {
  return api<GeoResponse>('/geox/update', 'POST', undefined, signal)
}
