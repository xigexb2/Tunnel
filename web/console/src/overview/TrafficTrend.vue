<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { loadReport, type Period, type ReportQuery } from '../history/api'
import { useConsole } from '../store'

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
const number = new Intl.NumberFormat('zh-CN')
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

watch([window, () => store.project], async ([range], _, onCleanup) => {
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
const peak = computed(() => {
  let maximum = 0n
  for (const item of result.value.values()) {
    if (item.in > maximum) maximum = item.in
    if (item.out > maximum) maximum = item.out
  }
  return maximum
})
const height = (value: bigint) => peak.value ? Number(value * 10_000n / peak.value) / 100 + '%' : '0%'
const caption = computed(() => error.value || (loading.value ? '正在加载流量' : result.value.size ? '' : '所选时段暂无流量数据'))
</script>

<template>
  <figure class="table-panel traffic-trend" aria-label="中继流量趋势" :aria-busy="loading">
    <figcaption class="trend-heading">
      <h2>中继流量趋势</h2>
      <div class="trend-controls">
        <select v-model="selected" class="trend-range" aria-label="流量时间范围">
          <option v-for="range in ranges" :key="range.value" :value="range.value">{{ range.label }}</option>
        </select>
        <a-button aria-label="刷新流量趋势" @click="requestedAt = Date.now()">刷新</a-button>
      </div>
    </figcaption>
    <div class="trend-legend"><span class="key inbound">入 · 上行</span><span class="key outbound">出 · 下行</span><span>单位 B</span></div>
    <div class="trend-axis">
      <span class="axis-high">{{ number.format(peak) }}</span>
      <span class="axis-zero">0</span>
      <div class="trend-plot">
        <div v-for="bucket in buckets" :key="bucket.at" class="trend-bucket"
          :title="bucket.value ? bucket.label + ' · 入 ' + number.format(bucket.value.in) + ' B · 出 ' + number.format(bucket.value.out) + ' B' : undefined">
          <template v-if="bucket.value">
            <span class="inbound" :style="{ height: height(bucket.value.in) }"></span>
            <span class="outbound" :style="{ height: height(bucket.value.out) }"></span>
          </template>
        </div>
        <span v-if="caption" class="trend-status" role="status">{{ caption }}</span>
      </div>
      <div class="trend-times"><span v-for="(label, index) in labels" :key="index">{{ label }}</span></div>
    </div>
  </figure>
</template>

<style scoped>
.traffic-trend { margin: 0 0 12px; }
.trend-heading, .trend-controls, .trend-legend { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; }
.trend-heading { justify-content: space-between; margin-bottom: 10px; }
.trend-heading h2 { margin: 0; font-size: 16px; }
.trend-range { min-width: 106px; min-height: 32px; padding: 4px 8px; border: 1px solid var(--console-border); border-radius: 6px; background: var(--console-surface); color: var(--console-text); font: inherit; }
.trend-range:focus-visible { outline: 2px solid var(--console-link); outline-offset: 2px; }
.trend-legend, .trend-axis { color: var(--console-muted); font-size: 12px; }
.key::before { content: ''; display: inline-block; width: .68em; height: .68em; margin-inline-end: 4px; background: var(--series); border-radius: 2px; }
.inbound { --series: #547bb5; }
.outbound { --series: #368b7a; }
.trend-axis { display: grid; grid-template: auto auto / auto minmax(0, 1fr); margin-top: 10px; column-gap: 8px; }
.axis-high, .axis-zero { grid-area: 1 / 1; text-align: right; line-height: 1; }
.axis-zero { align-self: end; }
.axis-high { align-self: start; }
.trend-plot {
  grid-area: 1 / 2;
  position: relative;
  display: flex;
  height: 140px;
  border: solid var(--console-border);
  border-width: 1px 0 1px 1px;
  background: linear-gradient(var(--console-border), var(--console-border)) center / 100% 1px no-repeat;
}
.trend-bucket { display: flex; flex: 1; justify-content: center; align-items: end; gap: 1px; min-width: 0; }
.trend-bucket span { width: min(36%, 12px); min-height: 2px; background: var(--series); border-radius: 2px 2px 0 0; }
.trend-status { position: absolute; top: 50%; left: 50%; translate: -50% -50%; max-width: 90%; text-align: center; background: var(--console-surface); padding: 3px 8px; }
.trend-times { grid-area: 2 / 2; display: flex; justify-content: space-between; margin-top: 4px; }
@media (max-width: 480px) { .trend-plot { height: 106px; } }
</style>
