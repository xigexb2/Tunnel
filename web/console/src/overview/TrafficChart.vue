<script setup lang="ts">
import { computed, ref } from 'vue'
import { byteDisplayUnit, byteParts, formatCount, formatNumber } from '../display/quantities'

type Reading = bigint | number
type TrafficPoint = { label: string; value?: { in: Reading; out: Reading } }
const props = defineProps<{
  points: readonly TrafficPoint[]
  labels: readonly (string | undefined)[]
  unit: 'B' | 'B/s' | '次'
  status: string
  showLatest?: boolean
  seriesLabels?: { in: string; out: string }
  tone?: 'requests' | 'errors'
}>()

const directions = [
  { key: 'in', label: '入 · 上行' },
  { key: 'out', label: '出 · 下行' },
] as const
const viewWidth = 1000
const viewHeight = 180
const base = 176
const plotHeight = 172
const selectedIndex = ref<number>()
const hoveredIndex = ref<number>()
const lastSampleIndex = computed(() => {
  const points = props.points
  for (let index = points.length - 1; index >= 0; index--) {
    if (points[index]?.value) return index
  }
  return -1
})
const latest = computed(() => props.points[lastSampleIndex.value]?.value)
const selection = computed(() => {
  const lastIndex = props.points.length - 1
  if (lastIndex < 0) return
  const index = Math.min(lastIndex, hoveredIndex.value ?? selectedIndex.value ?? Math.max(0, lastSampleIndex.value))
  const point = props.points[index]!
  const detail = point.value
    ? (props.seriesLabels?.in ?? '入') + ' ' + format(point.value.in) + ' · '
      + (props.seriesLabels?.out ?? '出') + ' ' + format(point.value.out)
    : '暂无采样'
  return { index, text: point.label + ' · ' + detail }
})
const hasSamples = computed(() => lastSampleIndex.value >= 0)
const peak = computed(() => {
  let maximum: Reading = 0n
  for (const { value } of props.points) {
    if (!value) continue
    if (value.in > maximum) maximum = value.in
    if (value.out > maximum) maximum = value.out
  }
  return maximum
})

const byteUnit = computed(() => byteDisplayUnit(peak.value))
const axisUnit = computed(() => props.unit === '次' ? '次' : byteUnit.value + (props.unit === 'B/s' ? '/s' : ''))
function axisValue(value: Reading) {
  return props.unit === '次' ? formatCount(value) : byteParts(value, byteUnit.value).value
}
const format = (value: Reading) => axisValue(value) + ' ' + axisUnit.value
const exact = (value: Reading) => (typeof value === 'bigint' ? formatCount(value) : formatNumber(value, 6)) + ' ' + props.unit
const xAt = (index: number) => props.points.length < 2 ? viewWidth / 2 : index * viewWidth / (props.points.length - 1)
function yAt(value: Reading) {
  const maximum = peak.value
  if (!maximum) return base
  const ratio = typeof value === 'bigint' && typeof maximum === 'bigint'
    ? Number(value * 10000n / maximum) / 10000 : Number(value) / Number(maximum)
  return base - ratio * plotHeight
}
const axis = computed(() => {
  const maximum = peak.value
  const middle = typeof maximum === 'bigint' ? maximum / 2n : maximum / 2
  const values = middle > 0 && axisValue(middle) !== axisValue(maximum) ? [maximum, middle, 0n]
    : maximum ? [maximum, 0n] : [0n]
  return values.map(value => ({ value, y: yAt(value) }))
})
const gridLines = computed(() => axis.value.length === 3
  ? axis.value.map(tick => tick.y)
  : [base - plotHeight, base - plotHeight / 2, base])

const chart = computed(() => directions.map(({ key }) => {
  const segments: { x: number; y: number }[][] = []
  let segment: { x: number; y: number }[] = []
  // 保留真实零值，未上报的时间段留空，避免连接断点。
  props.points.forEach(({ value }, index) => {
    if (value) segment.push({ x: xAt(index), y: yAt(value[key]) })
    else if (segment.length) {
      segments.push(segment)
      segment = []
    }
  })
  if (segment.length) segments.push(segment)
  const curves = segments.map(points => {
    const first = points[0]!
    const last = points.at(-1)!
    let path = 'M' + first.x + ' ' + first.y
    for (let index = 1; index < points.length; index++) {
      const before = points[index - 1]!
      const point = points[index]!
      const midpoint = (before.x + point.x) / 2
      path += ' C' + midpoint + ' ' + before.y + ' ' + midpoint + ' ' + point.y + ' ' + point.x + ' ' + point.y
    }
    return {
      path,
      area: path + ' L' + last.x + ' ' + base + ' H' + first.x + ' Z',
      marker: points.length === 1 ? first : undefined,
    }
  })
  return { key, curves }
}))

function pointerIndex(event: MouseEvent) {
  const bounds = (event.currentTarget as HTMLElement).getBoundingClientRect()
  const fraction = bounds.width ? (event.clientX - bounds.left) / bounds.width : 0
  return Math.round(Math.min(1, Math.max(0, fraction)) * (props.points.length - 1))
}

function inspect(event: PointerEvent) {
  if (event.pointerType === 'mouse' && hasSamples.value) hoveredIndex.value = pointerIndex(event)
}

function select(event: MouseEvent) {
  if (hasSamples.value) selectedIndex.value = pointerIndex(event)
}

function slide(event: Event) {
  hoveredIndex.value = undefined
  selectedIndex.value = (event.target as HTMLInputElement).valueAsNumber
}
</script>

<template>
  <div class="traffic-chart" :data-tone="tone">
    <div class="traffic-legend" aria-label="图例">
      <span v-for="{ key, label } in directions" :key="key" class="traffic-series" :class="key">
        {{ seriesLabels?.[key] ?? label }}
        <strong v-if="showLatest" :title="latest ? exact(latest[key]) : undefined">{{ latest ? format(latest[key]) : '待采样' }}</strong>
      </span>
      <span>单位 {{ axisUnit }}</span>
    </div>
    <div class="traffic-axes">
      <div class="traffic-scale" aria-hidden="true">
        <span v-for="tick in axis" :key="tick.y" :title="exact(tick.value)"
          :style="{ insetBlockStart: tick.y / viewHeight * 100 + '%' }">{{ axisValue(tick.value) }}</span>
      </div>
      <div class="traffic-plot" @pointermove="inspect" @pointerleave="hoveredIndex = undefined" @click="select">
        <svg :viewBox="'0 0 ' + viewWidth + ' ' + viewHeight" preserveAspectRatio="none" aria-hidden="true">
          <line v-for="y in gridLines" :key="y" class="traffic-grid-line" :x2="viewWidth" :y1="y" :y2="y"
            vector-effect="non-scaling-stroke" />
          <g v-for="{ key, curves } in chart" :key="key" :class="['traffic-series', key]">
            <path v-for="curve in curves" :key="curve.area" class="traffic-area" :d="curve.area" />
            <template v-for="curve in curves" :key="curve.path">
              <path class="traffic-line" :d="curve.path" vector-effect="non-scaling-stroke" />
              <path v-if="curve.marker" class="traffic-line traffic-dot" vector-effect="non-scaling-stroke"
                :d="'M' + curve.marker.x + ' ' + curve.marker.y + 'h.01'" />
            </template>
          </g>
        </svg>
        <span v-if="hasSamples && selection" class="traffic-marker"
          :style="{ left: xAt(selection.index) / viewWidth * 100 + '%' }" aria-hidden="true"></span>
        <input v-if="hasSamples && selection && points.length > 1" type="range" min="0" :max="points.length - 1"
          :value="selection.index" :aria-valuetext="selection.text" aria-label="查看图表采样点" @input="slide" />
        <span v-if="status" class="traffic-status" role="status">{{ status }}</span>
      </div>
      <div class="traffic-times" aria-hidden="true"><span v-for="(label, index) in labels" :key="index">{{ label }}</span></div>
    </div>
    <p v-if="hasSamples && selection" class="traffic-reading">{{ selection.text }}</p>
  </div>
</template>

<style scoped>
.traffic-chart {
  --series-in: var(--console-chart-in);
  --series-out: var(--console-chart-out);
  margin-block-start: 12px;
  min-inline-size: 0;
}
.traffic-chart[data-tone='requests'] { --series-out: var(--console-danger); }
.traffic-chart[data-tone='errors'] {
  --series-in: var(--console-warning);
  --series-out: var(--console-danger);
}
.traffic-legend { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 14px; }
.traffic-legend, .traffic-axes, .traffic-reading { color: var(--console-muted); font-size: 12px; }
.traffic-series.in { --series: var(--series-in); }
.traffic-series.out { --series: var(--series-out); }
.traffic-legend .traffic-series { display: inline-flex; align-items: center; gap: 6px; }
.traffic-legend .traffic-series::before {
  flex: 0 0 14px;
  border-block-start: 2px solid var(--series);
  content: '';
}
.traffic-legend .out::before { border-block-start-style: dashed; }
.traffic-legend strong { color: var(--console-text); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.traffic-axes { display: grid; grid-template: auto auto / auto minmax(0, 1fr); gap: 8px; margin-block-start: 16px; }
.traffic-scale { display: grid; text-align: end; font-variant-numeric: tabular-nums; }
.traffic-scale span {
  position: relative;
  grid-area: 1 / 1;
  align-self: start;
  translate: 0 -50%;
  line-height: 1;
}
.traffic-plot {
  position: relative;
  block-size: 180px;
  background: color-mix(in srgb, var(--console-surface-muted) 35%, var(--console-surface));
  border-radius: 8px;
}
.traffic-plot:focus-within { outline: 2px solid var(--console-focus); outline-offset: 3px; }
.traffic-plot svg { display: block; inline-size: 100%; block-size: 100%; overflow: visible; }
.traffic-plot input {
  position: absolute;
  inset: 0;
  inline-size: 100%;
  block-size: 100%;
  margin: 0;
  opacity: 0;
  pointer-events: none;
}
.traffic-grid-line { stroke: var(--console-chart-grid); }
.traffic-area { fill: var(--series); opacity: .08; }
.traffic-line { fill: none; stroke: var(--series); stroke-width: 2; stroke-linecap: round; }
.traffic-series.out .traffic-line { stroke-dasharray: 4 3; }
.traffic-series.in .traffic-dot { stroke-width: 7; }
.traffic-series.out .traffic-dot { stroke-width: 4; stroke-dasharray: none; }
.traffic-marker {
  position: absolute;
  inset-block: 0;
  border-inline-start: 1px dashed var(--console-muted);
  pointer-events: none;
}
.traffic-status {
  position: absolute;
  inset: 50% auto auto 50%;
  translate: -50% -50%;
  inline-size: max-content;
  max-inline-size: 88%;
  padding: 3px 8px;
  border: 1px solid var(--console-border);
  border-radius: 7px;
  background: var(--console-surface);
  text-align: center;
  overflow-wrap: anywhere;
  pointer-events: none;
}
.traffic-times {
  display: grid;
  grid-column: 2;
  grid-auto-flow: column;
  grid-auto-columns: minmax(0, 1fr);
  gap: 4px;
  text-align: center;
  font-variant-numeric: tabular-nums;
}
.traffic-times span:first-child { text-align: start; }
.traffic-times span:last-child { text-align: end; }
.traffic-reading { margin: 8px 0 0; overflow-wrap: anywhere; }
@media (max-width: 767px) {
  .traffic-plot { block-size: 150px; }
  .traffic-legend { column-gap: 10px; }
}
</style>
