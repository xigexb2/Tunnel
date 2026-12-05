<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { loadReport, type Period, type ReportQuery } from '../history/api'
import { useConsole } from '../store'

import ConsoleIcon from '../layout/ConsoleIcon.vue'
import TrafficChart from './TrafficChart.vue'

const store = useConsole()
const day = 86_400_000
const hour = day / 24
const shanghai = 8 * hour
const ranges = [
  { label: '当天', value: 'today', days: 1 },
  { label: '1天', value: '1d', days: 1 },
  { label: '2天', value: '2d', days: 2 },
  { label: '3天', value: '3d', days: 3 },
  { label: '7天', value: '7d', days: 7 },
  { label: '10天', value: '10d', days: 10 },
  { label: '半个月', value: '15d', days: 15 },
  { label: '一个月', value: '1m', months: 1 },
  { label: '一个季度', value: '3m', months: 3 },
  { label: '半年', value: '6m', months: 6 },
  { label: '一年', value: '1y', months: 12 },
]
const selected = ref('today')
const requestedAt = ref(Date.now())
const loading = ref(false)
const error = ref('')
type Bucket = { in: bigint; out: bigint }
type Window = { from: number; until: number; period: Period; step: number }
const result = shallowRef(new Map<number, Bucket>())
const time = new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit', hour12: false })
const date = new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', month: 'numeric', day: 'numeric' })

function calendarStart(end: number, months: number) {
  const boundary = new Date(end + shanghai)
  const dateOfMonth = boundary.getUTCDate()
  boundary.setUTCDate(1)
  boundary.setUTCMonth(boundary.getUTCMonth() - months)
  const lastDay = new Date(Date.UTC(boundary.getUTCFullYear(), boundary.getUTCMonth() + 1, 0)).getUTCDate()
  boundary.setUTCDate(Math.min(dateOfMonth, lastDay))
  return +boundary - shanghai
}

const window = computed<Window>(() => {
  const now = requestedAt.value
  const today = Math.floor((now + shanghai) / day) * day - shanghai
  const option = ranges.find(range => range.value === selected.value) ?? ranges[0]!
  if (option.value === 'today') return { from: today, until: today + day, period: 'hour', step: hour }
  if (option.value === '1d') {
    const until = Math.floor(now / hour) * hour + hour
    return { from: until - day, until, period: 'hour', step: hour }
  }
  const until = today + day
  const from = option.months ? calendarStart(until, option.months) : until - option.days! * day
  return { from, until, period: 'day', step: (option.months && option.months > 1 ? 7 : 1) * day }
})

watch([window, () => store.account?.username], async ([range], _, onCleanup) => {
  const request = new AbortController()
  onCleanup(() => request.abort())
  const query: ReportQuery = {
    from: range.from, until: range.until, period: range.period, dimension: 'account', source: 'relay', order: 'oldest',
  }
  result.value = new Map()
  loading.value = true
  error.value = ''
  try {
    const summed = new Map<number, Bucket>()
    let cursor: string | undefined
    do {
      const page = await loadReport(query, 200, cursor, request.signal)
      for (const row of page.rows) {
        if (row.bucket < range.from || row.bucket >= range.until || row.bytes_up === null || row.bytes_down === null) continue
        const start = range.from + Math.floor((row.bucket - range.from) / range.step) * range.step
        const totals = summed.get(start) ?? { in: 0n, out: 0n }
        totals.in += BigInt(row.bytes_up)
        totals.out += BigInt(row.bytes_down)
        summed.set(start, totals)
      }
      const next = page.has_more ? page.next_cursor ?? undefined : undefined
      if (next && next === cursor) throw new Error('流量统计分页未前进')
      cursor = next
    } while (cursor)
    if (!request.signal.aborted) result.value = summed
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '流量加载失败'
  } finally {
    if (!request.signal.aborted) loading.value = false
  }
}, { immediate: true })

const buckets = computed(() => {
  const { from, until, step, period } = window.value
  const format = period === 'hour' ? time : date
  return Array.from({ length: Math.ceil((until - from) / step) }, (_, index) => {
    const at = from + index * step
    return { at, label: format.format(at), value: result.value.get(at) }
  })
})
const labels = computed(() => {
  const points = buckets.value
  return [points[0]?.label, points[Math.floor((points.length - 1) / 2)]?.label, points.at(-1)?.label]
})
const caption = computed(() => error.value || (loading.value ? '正在加载流量' : result.value.size ? '' : '所选时段暂无流量数据'))
</script>

<template>
  <figure class="table-panel traffic-trend" aria-label="中继流量趋势" :aria-busy="loading">
    <figcaption class="trend-heading">
      <h2>中继流量趋势</h2>
      <div class="trend-controls">
        <label class="trend-range">
          <ConsoleIcon name="calendar" />
          <select v-model="selected" aria-label="流量时间范围">
            <option v-for="range in ranges" :key="range.value" :value="range.value">{{ range.label }}</option>
          </select>
        </label>
        <a-button aria-label="刷新流量趋势" :loading="loading" @click="requestedAt = Date.now()">刷新</a-button>
      </div>
    </figcaption>
    <TrafficChart :key="selected" :points="buckets" :labels="labels" unit="B" :status="caption" />
  </figure>
</template>

<style scoped>
.traffic-trend { margin: 0; }
.trend-heading, .trend-controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.trend-heading { justify-content: space-between; }
.trend-heading h2 { margin: 0; color: var(--console-text); font-size: 16px; font-weight: 690; }
.trend-range {
  position: relative;
  flex: 1 1 auto;
  min-inline-size: 110px;
}
.trend-range svg {
  position: absolute;
  inset-block-start: 50%;
  inset-inline-start: 9px;
  translate: 0 -50%;
  color: var(--console-muted);
  pointer-events: none;
}
.trend-range select {
  inline-size: 100%;
  min-block-size: 34px;
  padding: 4px 8px 4px 28px;
  border: 1px solid var(--console-control-border);
  border-radius: 8px;
  background: var(--console-surface);
  color: var(--console-text);
  font: inherit;
}
.trend-range select:focus-visible { outline: 2px solid var(--console-focus); outline-offset: 2px; }
@media (max-width: 767px) {
  .trend-controls .ant-btn, .trend-range select { min-block-size: 44px; }
}
</style>
