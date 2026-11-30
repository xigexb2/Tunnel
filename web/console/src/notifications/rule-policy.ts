import type { EventKind, MetricThreshold, RulePolicy } from './api'

type MetricSetting = { label: string; maximum: number; initial: MetricThreshold }

const metrics: Partial<Record<EventKind, MetricSetting>> = {
  gateway_access_failure_rate: {
    label: '%', maximum: 100, initial: { trigger: 20, recovery: 5, window_secs: 60, min_samples: 10 },
  },
  gateway_active_sessions: {
    label: '个', maximum: 1_000_000, initial: { trigger: 100, recovery: 80, window_secs: 60, min_samples: 0 },
  },
  gateway_traffic_rate: {
    label: 'KiB/s', maximum: 1_000_000_000, initial: { trigger: 10_240, recovery: 8_192, window_secs: 60, min_samples: 0 },
  },
  relay_unavailable: {
    label: '次', maximum: 1_000_000_000, initial: { trigger: 3, recovery: 0, window_secs: 60, min_samples: 0 },
  },
}

export const metricSetting = (event: EventKind) => metrics[event]

export function rulePolicy(event: EventKind, current?: RulePolicy): RulePolicy {
  const setting = metricSetting(event)
  return {
    metric: setting ? { ...(current?.metric ?? setting.initial) } : null,
    quiet_hours: current?.quiet_hours ? { ...current.quiet_hours } : null,
    cooldown_secs: current?.cooldown_secs ?? 0,
    group_by: current?.group_by ?? 'resource',
    skip_unsent_recovery: current?.skip_unsent_recovery ?? false,
  }
}

function within(value: number, low: number, high: number) {
  return Number.isInteger(value) && value >= low && value <= high
}

export function policyError(event: EventKind, policy: RulePolicy): string | undefined {
  const setting = metricSetting(event)
  const metric = policy.metric
  if (setting && (!metric || !within(metric.trigger, 1, setting.maximum) ||
    !within(metric.recovery, 0, metric.trigger - 1) || !within(metric.window_secs, 15, 300) ||
    !(setting.initial.min_samples ? within(metric.min_samples, 1, 10_000) : metric.min_samples === 0))) {
    return '请填写有效的观察窗口与阈值，恢复值须小于触发值'
  }
  if (!within(policy.cooldown_secs, 0, 86_400)) return '抑制时长须为 0 至 86400 秒'
  const hours = policy.quiet_hours
  if (!hours) return undefined
  if (!within(hours.start_minute, 0, 1439) || !within(hours.end_minute, 0, 1439) ||
    hours.start_minute === hours.end_minute) return '请填写不同的静默开始与结束时间'
  try {
    new Intl.DateTimeFormat('zh-CN', { timeZone: hours.timezone })
  } catch {
    return '请输入有效的时区，例如 Asia/Shanghai'
  }
  return undefined
}

export function clockLabel(minute: number): string {
  if (!Number.isFinite(minute)) return ''
  return [Math.floor(minute / 60), minute % 60].map(part => String(part).padStart(2, '0')).join(':')
}

export function clockMinute(value: string): number {
  if (!/^\d{2}:\d{2}$/.test(value)) return Number.NaN
  const [hours, minutes] = value.split(':').map(Number)
  return hours * 60 + minutes
}
