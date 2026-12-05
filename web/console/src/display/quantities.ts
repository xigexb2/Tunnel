type Quantity = number | bigint | string | null | undefined

const locale = 'zh-CN-u-nu-latn'
const missing = '—'
const formatters = [0, 1, 2, 3, 4, 5, 6].map(maximumFractionDigits => new Intl.NumberFormat(locale, { maximumFractionDigits }))
const byteUnits = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'] as const
type ByteUnit = (typeof byteUnits)[number]
const byteScales = byteUnits.map((_, index) => 1024n ** BigInt(index))

export function formatNumber(value: number | null | undefined, maximumFractionDigits = 2): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return missing
  const formatter = formatters[maximumFractionDigits] ?? new Intl.NumberFormat(locale, { maximumFractionDigits })
  return formatter.format(value === 0 ? 0 : value)
}

function quantity(value: Quantity): number | bigint | undefined {
  if (typeof value === 'bigint') return value
  if (typeof value === 'number' && Number.isFinite(value)) {
    return Number.isInteger(value) ? BigInt(value) : value
  }
  if (typeof value === 'string' && /^-?\d+$/.test(value)) return BigInt(value)
}

export function formatCount(value: Quantity): string {
  const parsed = quantity(value)
  return parsed === undefined ? missing : formatters[0]!.format(parsed)
}

function hundredths(value: number | bigint, scale: bigint) {
  // 大流量计数使用整数舍入，避免先把精确字节数压成浮点数。
  if (typeof value === 'bigint') return (value * 100n + scale / 2n) / scale
  return BigInt(Math.round(value / Number(scale) * 100))
}

export function byteDisplayUnit(value: Quantity): ByteUnit {
  const parsed = quantity(value)
  const magnitude = parsed === undefined ? 0n : parsed < 0 ? -parsed : parsed
  let index = 0
  while (index < byteScales.length - 1 && hundredths(magnitude, byteScales[index]!) >= 102_400n) index++
  return byteUnits[index]!
}

export function byteParts(value: Quantity, unit = byteDisplayUnit(value)) {
  const parsed = quantity(value)
  if (parsed === undefined) return { value: missing, unit: '' }
  const negative = parsed < 0
  const absolute = negative ? -parsed : parsed
  const rounded = hundredths(absolute, byteScales[byteUnits.indexOf(unit)]!)
  if (absolute > 0 && rounded === 0n) {
    return { value: negative ? '> -0.01' : '< 0.01', unit }
  }
  const whole = formatters[0]!.format(rounded / 100n)
  const decimal = (rounded % 100n).toString().padStart(2, '0').replace(/0+$/, '')
  return { value: (negative ? '-' : '') + whole + (decimal ? '.' + decimal : ''), unit }
}

export function formatBytes(value: Quantity): string {
  const formatted = byteParts(value)
  return formatted.unit ? formatted.value + ' ' + formatted.unit : formatted.value
}

export function formatByteRate(value: Quantity): string {
  const formatted = byteParts(value)
  return formatted.unit ? formatted.value + ' ' + formatted.unit + '/s' : formatted.value
}

export function formatDuration(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return missing
  if (ms !== 0 && Math.abs(ms) < 5) return formatLatency(ms)
  const parts = [
    [8_640_000, '天'], [360_000, '小时'], [6_000, '分钟'], [100, '秒'],
  ] as const
  // 先在原始时长上舍入，保证临界值可以进到分、小时或天。
  let rest = Math.round(Math.abs(ms) / 10)
  const labels: string[] = []
  for (const [scale, label] of parts) {
    const amount = label === '秒' ? rest / scale : Math.floor(rest / scale)
    if (amount) labels.push(formatNumber(amount) + label)
    rest %= scale
  }
  return (ms < 0 ? '-' : '') + (labels.join('') || '0秒')
}

export function formatLatency(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return missing
  if (ms === 0) return '0秒'
  const magnitude = Math.abs(ms)
  const sign = ms < 0 ? '-' : ''
  if (magnitude >= 999.995) return formatDuration(ms)
  const [scale, unit] = magnitude >= 0.999995 ? [1, 'ms'] : magnitude >= 0.000999995 ? [1_000, 'μs'] : [1_000_000, 'ns']
  const value = magnitude * scale
  if (value < 0.005) return ms < 0 ? '> -0.01 ns' : '< 0.01 ns'
  return sign + formatNumber(value) + ' ' + unit
}
