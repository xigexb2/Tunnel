function formatter(timeZone: string) {
  return new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  })
}

/** 将 Unix 秒或毫秒格式化为管理台统一显示格式。 */
export function formatDateTime(
  value: number | null | undefined,
  unit: 'seconds' | 'milliseconds' = 'seconds',
  timeZone = 'Asia/Shanghai',
) {
  if (value == null || !Number.isFinite(value)) return '—'
  const timestamp = unit === 'seconds' ? value * 1000 : value
  const date = new Date(timestamp)
  if (!Number.isFinite(date.getTime())) return '—'
  const fields = Object.fromEntries(formatter(timeZone).formatToParts(date).map(({ type, value }) => [type, value]))
  return `${fields.year}-${fields.month}-${fields.day} ${fields.hour}:${fields.minute}:${fields.second}`
}
