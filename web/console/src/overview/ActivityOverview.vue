<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import TunnelMetrics from '../TunnelMetrics.vue'
import MappingApplyStatus from '../operations/MappingApplyStatus.vue'
import type { Device, Mapping, Status } from '../api'

type Sample = { observed: number; up: bigint; down: bigint }
const props = defineProps<{
  status: Status; mappings: Mapping[]; devices: Device[]; observedAt?: number; requestMs?: number; refreshing: boolean
}>()
const emit = defineEmits<{
  navigate: [panel: 'diagnostics' | 'mappings' | 'traffic' | 'devices']
  refresh: []
  mapping: [mapping: Mapping]
  failures: []
}>()
const samples = ref<Sample[]>([])
const now = ref(Date.now())
let previous: Sample | undefined
let timer: ReturnType<typeof setInterval> | undefined

// 累计字节先按整数求差；服务重启或采样暂停后从新基线开始。
watch(() => props.status, status => {
  if (!props.observedAt) {
    previous = undefined
    samples.value = []
    return
  }
  const current = { observed: performance.now(), up: BigInt(status.upload), down: BigInt(status.download) }
  const baseline = previous
  previous = current
  if (!baseline) return
  const elapsed = Math.round(current.observed - baseline.observed)
  if (elapsed < 1 || elapsed > 20_000 || current.up < baseline.up || current.down < baseline.down) {
    samples.value = []
    return
  }
  const milliseconds = BigInt(elapsed)
  samples.value = [...samples.value.slice(-23), {
    observed: current.observed,
    up: (current.up - baseline.up) * 1000n / milliseconds,
    down: (current.down - baseline.down) * 1000n / milliseconds,
  }]
}, { immediate: true })

const routes = computed(() => Object.values(props.status.route_metrics ?? {}))
const active = computed(() => routes.value.reduce((sum, item) => sum + item.active, 0))
const failed = computed(() => routes.value.reduce((sum, item) => sum + BigInt(item.failed), 0n))
const issues = computed(() => props.mappings.filter(row => row.config_state === 'failed'
  || (row.enabled && row.listening === false)).length)
const pending = computed(() => props.mappings.filter(row => row.config_state === 'pending' || row.config_state === 'committed'))
const offline = computed(() => props.devices.filter(device => !device.online))
const recentProblems = computed(() => [
  ...props.mappings.filter(row => row.config_state === 'failed' || (row.enabled && row.listening === false)),
  ...pending.value.filter(row => row.listening !== false || !row.enabled),
].slice(0, 8))
const stale = computed(() => props.observedAt !== undefined && now.value - props.observedAt >= 12_000)
const sampleTime = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', second: '2-digit', timeZone: 'Asia/Shanghai' })
const workLatency = computed(() => {
  const sample = props.status.work_latency
  if (!sample || !props.observedAt) return undefined
  const age = sample.age_ms + Math.max(0, now.value - props.observedAt)
  return { milliseconds: sample.milliseconds, age }
})
const latencyNumber = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 1 })
const latest = computed(() => samples.value.at(-1))
const peak = computed(() => samples.value.flatMap(sample => [sample.up, sample.down])
  .reduce((maximum, current) => current > maximum ? current : maximum, 0n))
const format = (value: bigint) => value.toLocaleString('zh-CN')
const rate = (value: bigint) => `${format(value)} B/s`
const height = (value: bigint) => `${peak.value ? Number(value) / Number(peak.value) * 100 : 0}%`

onMounted(() => { timer = setInterval(() => { now.value = Date.now() }, 1_000) })
onUnmounted(() => clearInterval(timer))
</script>

<template>
  <section aria-label="运行概览">
    <div class="overview-toolbar overview-refresh">
      <a-space wrap>
        <a-tag v-if="stale" color="orange">运行数据未及时更新</a-tag>
        <span v-if="observedAt">最近更新 {{ sampleTime.format(observedAt) }}</span>
        <span v-if="requestMs != null">管理状态请求耗时 {{ requestMs }} 毫秒</span>
      </a-space>
      <a-button size="small" :loading="refreshing" @click="emit('refresh')">刷新运行状态</a-button>
    </div>
    <TunnelMetrics :status="status" />
    <div class="metrics overview-counts">
      <a-statistic title="活跃连接" :value="active" />
      <a-statistic title="当前进程失败建连" :value="format(failed)" />
      <a-statistic title="配置或监听异常" :value="issues" />
      <a-statistic title="待应用映射" :value="pending.length" />
      <a-statistic title="离线设备" :value="offline.length" />
      <div>
        <a-statistic title="最近工作连接耗时"
          :value="workLatency ? latencyNumber.format(workLatency.milliseconds) : '待采样'"
          :suffix="workLatency ? '毫秒' : undefined" />
        <p v-if="workLatency" class="work-latency-age">提供端绑定 · {{ Math.floor(workLatency.age / 1000) }} 秒前</p>
      </div>
    </div>
    <figure class="table-panel live-traffic">
      <figcaption class="overview-toolbar">
        <h2>实时中继速率</h2>
        <a-button size="small" @click="emit('navigate', 'traffic')">历史流量</a-button>
      </figcaption>
      <div v-if="latest" class="traffic-summary">
        <span class="traffic-key up">上行 <strong>{{ rate(latest.up) }}</strong></span>
        <span class="traffic-key down">下行 <strong>{{ rate(latest.down) }}</strong></span>
        <span>图表峰值 {{ rate(peak) }}</span>
      </div>
      <div v-if="samples.length" class="traffic-chart" aria-hidden="true">
        <div v-for="sample in samples" :key="sample.observed" class="traffic-point" :title="`上行 ${rate(sample.up)} / 下行 ${rate(sample.down)}`">
          <span class="up" :style="{ height: height(sample.up) }" />
          <span class="down" :style="{ height: height(sample.down) }" />
        </div>
      </div>
      <p v-else class="traffic-empty">等待下一次采样</p>
    </figure>
    <section v-if="recentProblems.length" class="table-panel overview-pending" aria-label="待处理配置">
      <header class="overview-toolbar">
        <h2>待处理配置</h2>
        <a-button size="small" @click="emit('failures')">查看失败履历</a-button>
      </header>
      <ul class="overview-problems">
        <li v-for="row in recentProblems" :key="row.path">
          <a-button type="link" @click="emit('mapping', row)">{{ row.label }}</a-button>
          <code>{{ row.path }}</code>
          <MappingApplyStatus :config="row" />
          <a-tag v-if="row.enabled && row.listening === false" color="orange">监听未就绪</a-tag>
        </li>
      </ul>
    </section>
    <div class="overview-toolbar overview-actions">
      <a-space wrap>
        <a-button @click="emit('navigate', 'mappings')">查看映射状态</a-button>
        <a-button @click="emit('navigate', 'devices')">查看设备状态</a-button>
        <a-button @click="emit('navigate', 'diagnostics')">链路诊断与延迟</a-button>
      </a-space>
    </div>
  </section>
</template>

<style scoped>
.overview-toolbar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
.overview-toolbar h2 { margin: 0; font-size: 17px; }
.overview-counts { margin-top: 0; }
.work-latency-age { margin: 2px 0 0; color: var(--console-muted); font-size: 12px; }
.overview-refresh { color: var(--console-muted); margin-block-end: 12px; }
.live-traffic { margin: 0; }
.traffic-summary { display: flex; flex-wrap: wrap; gap: 8px 16px; margin: 12px 0; color: var(--console-muted); }
.traffic-summary strong { color: var(--console-text); font-variant-numeric: tabular-nums; }
.traffic-key::before { display: inline-block; width: 9px; height: 9px; margin-inline-end: 5px; content: ''; }
.traffic-chart { display: flex; align-items: stretch; gap: 3px; height: 110px; border-bottom: 1px solid var(--console-border); }
.traffic-point { flex: 1; max-width: 34px; display: flex; align-items: flex-end; gap: 2px; }
.traffic-point span { flex: 1; min-width: 2px; }
.traffic-key.up::before, .traffic-point .up { background: #6385ba; }
.traffic-key.down::before, .traffic-point .down { background: #4d9b89; }
.traffic-empty { color: var(--console-muted); margin-bottom: 0; }
.overview-actions { margin-top: 12px; }
.overview-pending { margin-top: 12px; }
.overview-problems { margin: 8px 0 0; padding: 0; list-style: none; }
.overview-problems li { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; padding-block: 6px; border-bottom: 1px solid var(--console-border); }
.overview-problems li:last-child { border-bottom: 0; }
.overview-problems .ant-btn { padding-inline: 0; }
</style>
