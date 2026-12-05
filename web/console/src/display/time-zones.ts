import { timeZoneIds } from './time-zone-ids'

const cityNames: Readonly<Record<string, string>> = {
  'Asia/Shanghai': '中国标准时间 · 北京、上海、重庆',
  UTC: '协调世界时',
  'Asia/Chongqing': '重庆',
  'Asia/Hong_Kong': '香港',
  'Asia/Macau': '澳门',
  'Asia/Taipei': '台北',
  'Asia/Urumqi': '乌鲁木齐',
  'Asia/Tokyo': '东京',
  'Asia/Seoul': '首尔',
  'Asia/Singapore': '新加坡',
  'Asia/Bangkok': '曼谷',
  'Asia/Ho_Chi_Minh': '胡志明市',
  'Asia/Jakarta': '雅加达',
  'Asia/Kuala_Lumpur': '吉隆坡',
  'Asia/Manila': '马尼拉',
  'Asia/Kolkata': '印度 · 加尔各答、新德里、孟买',
  'Asia/Kathmandu': '加德满都',
  'Asia/Dubai': '迪拜',
  'Asia/Riyadh': '利雅得',
  'Asia/Jerusalem': '耶路撒冷',
  'Asia/Tehran': '德黑兰',
  'Europe/London': '伦敦',
  'Europe/Paris': '巴黎',
  'Europe/Berlin': '柏林',
  'Europe/Rome': '罗马',
  'Europe/Madrid': '马德里',
  'Europe/Amsterdam': '阿姆斯特丹',
  'Europe/Zurich': '苏黎世',
  'Europe/Moscow': '莫斯科',
  'Europe/Istanbul': '伊斯坦布尔',
  'America/New_York': '纽约 · 美国东部',
  'America/Chicago': '芝加哥 · 美国中部',
  'America/Denver': '丹佛 · 美国山地',
  'America/Los_Angeles': '洛杉矶 · 美国西部',
  'America/Toronto': '多伦多',
  'America/Vancouver': '温哥华',
  'America/Mexico_City': '墨西哥城',
  'America/Sao_Paulo': '圣保罗',
  'America/Argentina/Buenos_Aires': '布宜诺斯艾利斯',
  'Africa/Cairo': '开罗',
  'Africa/Johannesburg': '约翰内斯堡',
  'Africa/Nairobi': '内罗毕',
  'Australia/Sydney': '悉尼',
  'Australia/Melbourne': '墨尔本',
  'Australia/Perth': '珀斯',
  'Pacific/Auckland': '奥克兰',
  'Pacific/Honolulu': '檀香山 · 夏威夷',
}

const preferredIds = ['Asia/Shanghai', 'UTC', 'Asia/Hong_Kong', 'Asia/Tokyo', 'Europe/London',
  'Europe/Paris', 'America/New_York', 'America/Los_Angeles', 'Australia/Sydney']
const preferred = new Set(preferredIds)
const listed = new Set<string>(timeZoneIds)

type TimeZoneOption = { value: string; label: string }

function optionFor(value: string): TimeZoneOption {
  const city = cityNames[value]
  return { value, label: city ? `${value}（${city}）` : value }
}

const options = [...preferredIds, ...timeZoneIds.filter(value => !preferred.has(value))].map(optionFor)

/// 保留服务器已保存的 IANA 别名，其他可选项使用固定目录。
export function timeZoneOptions(current: string): TimeZoneOption[] {
  return current && !listed.has(current) ? [optionFor(current), ...options] : options
}

export function filterTimeZones(query: string, option?: TimeZoneOption): boolean {
  const normalize = (value: string) => value.toLowerCase().trim().replace(/[\s_/-]+/g, ' ')
  return Boolean(option && normalize(option.label).includes(normalize(query)))
}

export function isKnownTimeZone(value: string): boolean {
  return listed.has(value)
}
