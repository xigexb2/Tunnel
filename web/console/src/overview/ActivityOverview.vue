<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import MetricTile from './MetricTile.vue'
import ConsoleIcon from '../layout/ConsoleIcon.vue'
import TunnelMetrics from '../TunnelMetrics.vue'
import MappingApplyStatus from '../operations/MappingApplyStatus.vue'
import type { Client, Mapping, Status } from '../api'
import { useConsole } from '../store'
import RelayRateChart from './RelayRateChart.vue'
import TrafficTrend from './TrafficTrend.vue'

type Sample = { observed: number; up: bigint; down: bigint }
const props = defineProps<{
  status: Status; mappings: Mapping[]; devices: Client[]; observedAt?: number; requestMs?: number; refreshing: boolean
}>()
const emit = defineEmits<{
  navigate: [panel: 'diagnostics' | 'mappings' | 'traffic' | 'clients']
  refresh: []
  mapping: [mapping: Mapping]
  failures: []
}>()
const samples = ref<Sample[]>([])
const consoleState = useConsole()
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
const mappingOverview = computed(() => {
  let effective = 0
  let failed = 0
  let preparing = 0
  let confirming = 0
  const issues: Mapping[] = []
  const pending: Mapping[] = []
  for (const row of props.mappings) {
    const listenerUnavailable = row.enabled && row.port != null && row.listening !== true
    if (row.enabled && !listenerUnavailable) effective++
    if (row.config_state === 'pending') preparing++
    if (row.config_state === 'committed') confirming++
    if (row.config_state === 'failed' || listenerUnavailable) {
      failed++
      issues.push(row)
    } else if (row.config_state === 'pending' || row.config_state === 'committed') {
      pending.push(row)
    }
  }
  return { effective, failed, preparing, confirming, problems: [...issues, ...pending] }
})
const problemKeyword = ref('')
const problemStatus = ref('')
const problemStates = [
  { label: '全部状态', value: '' },
  { label: '配置失败', value: 'failed' },
  { label: '监听未就绪', value: 'listener' },
  { label: '待客户端准备', value: 'pending' },
  { label: '待客户端确认', value: 'committed' },
]
const problems = useListPage(() => mappingOverview.value.problems.filter(row => {
  const matchesState = !problemStatus.value || (problemStatus.value === 'listener'
    ? row.enabled && row.port != null && row.listening !== true
    : row.config_state === problemStatus.value)
  return matchesState && matchesKeyword(problemKeyword.value, row.label, row.path)
}), () => [problemKeyword.value, problemStatus.value])
const offline = computed(() => props.devices.filter(device => !device.online))
const stale = computed(() => props.observedAt !== undefined && now.value - props.observedAt >= 12_000)
const sampleTime = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', second: '2-digit', timeZone: 'Asia/Shanghai' })
const workLatency = computed(() => {
  const sample = props.status.work_latency
  if (!sample || !props.observedAt) return undefined
  const age = sample.age_ms + Math.max(0, now.value - props.observedAt)
  return { milliseconds: sample.milliseconds, age }
})
const latencyNumber = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 1 })
const format = (value: bigint) => value.toLocaleString('zh-CN')

onMounted(() => { timer = setInterval(() => { now.value = Date.now() }, 1_000) })
onUnmounted(() => clearInterval(timer))
const actionLinks = [
  { panel: 'mappings', label: '查看映射状态', description: '检查转发规则与配置同步', icon: 'mapping' },
  { panel: 'clients', label: '查看客户端状态', description: '检查客户端在线状态', icon: 'devices' },
  { panel: 'diagnostics', label: '链路诊断与延迟', description: '定位链路连接问题', icon: 'activity' },
] as const
const quickActions = computed(() => actionLinks.filter(action => consoleState.can('page.' + action.panel)))
</script>

<template>
  <section class="activity-overview" aria-label="运行概览">
    <div class="overview-toolbar overview-refresh">
      <div class="overview-updated">
        <a-tag v-if="stale" color="orange">运行数据未及时更新</a-tag>
        <span v-if="observedAt">最近更新 {{ sampleTime.format(observedAt) }}</span>
        <span v-if="requestMs != null">管理状态请求耗时 {{ requestMs }} 毫秒</span>
      </div>
      <a-button :loading="refreshing" @click="emit('refresh')">
        <template #icon><ConsoleIcon v-if="!refreshing" name="sync" /></template>
        刷新运行状态
      </a-button>
    </div>

    <TunnelMetrics :status="status">
      <template #after-online>
        <MetricTile label="有效映射" :value="mappingOverview.effective" icon="mapping" tone="violet"
          aria-label="有效映射，使用已启用的配置，原生端口须已监听" />
      </template>
      <MetricTile label="活跃转发会话" :value="active" icon="activity" tone="blue"
        aria-label="活跃转发会话，统计经过网关的流量" />
      <MetricTile label="离线设备" :value="offline.length" icon="offline" tone="amber" />
      <MetricTile label="配置或监听异常" :value="mappingOverview.failed" icon="alert" tone="rose" />
      <MetricTile label="最近一次成功绑定耗时" icon="clock" tone="rose"
        :value="workLatency ? latencyNumber.format(workLatency.milliseconds) : '待采样'"
        :unit="workLatency ? '毫秒' : undefined"
        :note="workLatency ? Math.floor(workLatency.age / 1000) + ' 秒前' : undefined"
        title="网关下发工作请求至提供端绑定" />
    </TunnelMetrics>

    <section v-if="quickActions.length" class="table-panel overview-actions" aria-labelledby="overview-actions-title">
      <h2 id="overview-actions-title">快捷操作</h2>
      <div class="overview-action-grid">
        <button v-for="action in quickActions" :key="action.panel" type="button" class="overview-action"
          @click="emit('navigate', action.panel)">
          <span class="overview-action-icon"><ConsoleIcon :name="action.icon" /></span>
          <span class="overview-action-text">
            <strong>{{ action.label }}</strong>
            <small>{{ action.description }}</small>
          </span>
          <ConsoleIcon name="chevron" class="overview-action-arrow" />
        </button>
      </div>
    </section>

    <div class="overview-charts" :class="{ 'has-history': consoleState.can('page.traffic') }">
      <figure class="table-panel live-traffic">
        <figcaption class="overview-toolbar">
          <h2>实时中继速率</h2>
          <a-button v-if="consoleState.can('page.traffic')" @click="emit('navigate', 'traffic')">历史流量</a-button>
        </figcaption>
        <RelayRateChart :samples="samples" />
      </figure>
      <TrafficTrend v-if="consoleState.can('page.traffic')" />
    </div>

    <section class="table-panel overview-pending" aria-label="配置状态">
      <header class="overview-toolbar">
        <h2>配置状态</h2>
        <a-button v-if="consoleState.can('page.configurationHistory') && mappingOverview.problems.length"
          @click="emit('failures')">查看失败履历</a-button>
      </header>
      <dl class="overview-config-summary">
        <div><dt>待设备准备</dt><dd>{{ mappingOverview.preparing }}</dd></div>
        <div><dt>待设备确认</dt><dd>{{ mappingOverview.confirming }}</dd></div>
        <div><dt>工作连接准备失败</dt><dd>{{ format(failed) }}</dd></div>
      </dl>
      <div v-if="mappingOverview.problems.length" class="overview-problem-filters">
        <a-input v-model:value="problemKeyword" placeholder="搜索映射名称或路径" aria-label="搜索待处理配置" allow-clear />
        <a-select v-model:value="problemStatus" :options="problemStates" aria-label="筛选配置状态" />
      </div>
      <p v-if="mappingOverview.problems.length && !problems.total.value" class="compact-empty">没有符合条件的配置</p>
      <ul v-if="problems.total.value" class="overview-problems">
        <li v-for="row in problems.visibleRows.value" :key="row.path">
          <a-button v-if="consoleState.can('page.mappings')" type="link" @click="emit('mapping', row)">{{ row.label }}</a-button>
          <strong v-else>{{ row.label }}</strong>
          <code>{{ row.path }}</code>
          <MappingApplyStatus :config="row" />
          <a-tag v-if="row.enabled && row.port != null && row.listening !== true" color="orange">监听未就绪</a-tag>
        </li>
      </ul>
      <ListPagination v-if="mappingOverview.problems.length" :page="problems.page.value"
        :page-size="problems.pageSize.value" :total="problems.total.value" @change="problems.setPage" />
    </section>
  </section>
</template>

<style scoped>
.activity-overview { display: grid; gap: 16px; }
.activity-overview > *, .overview-charts > * { min-inline-size: 0; margin: 0; }
.overview-toolbar, .overview-updated { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; }
.overview-toolbar { justify-content: space-between; }
.overview-refresh { color: var(--console-muted); font-size: 13px; }
.overview-refresh .ant-btn { margin-inline-start: auto; }
.overview-refresh .ant-btn :deep(svg) { font-size: 15px; vertical-align: -2px; }
.activity-overview h2 { margin: 0; color: var(--console-text); font-size: 16px; font-weight: 690; }
.overview-action-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 210px), 1fr));
  gap: 10px;
  margin-block-start: 12px;
}
.overview-action {
  display: flex;
  align-items: center;
  gap: 10px;
  min-inline-size: 0;
  min-block-size: 60px;
  padding: 9px 12px;
  border: 1px solid transparent;
  border-radius: 9px;
  background: var(--console-surface-muted);
  color: var(--console-text);
  font: inherit;
  text-align: start;
  cursor: pointer;
}
.overview-action:hover, .overview-action:focus-visible {
  border-color: var(--console-link);
  background: var(--console-selected);
}
.overview-action:focus-visible { outline: 2px solid var(--console-link); outline-offset: 2px; }
.overview-action-icon {
  display: grid;
  flex: none;
  place-items: center;
  inline-size: 38px;
  block-size: 38px;
  border-radius: 9px;
  background: var(--console-selected);
  color: var(--console-link);
  font-size: 19px;
}
.overview-action-text { display: grid; flex: 1; min-inline-size: 0; overflow-wrap: anywhere; }
.overview-action-text small, .overview-action-arrow { color: var(--console-muted); }
.overview-charts { display: grid; gap: 16px; }
.overview-config-summary {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  margin: 12px 0 0;
  padding: 10px 0;
  border-radius: 8px;
  background: var(--console-surface-muted);
}
.overview-config-summary div { min-inline-size: 0; padding-inline: 12px; }
.overview-config-summary div + div { border-inline-start: 1px solid var(--console-border); }
.overview-config-summary dt { color: var(--console-muted); font-size: 12px; overflow-wrap: anywhere; }
.overview-config-summary dd { margin: 3px 0 0; font-weight: 680; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.overview-problem-filters { display: flex; flex-wrap: wrap; gap: 8px; margin-block: 12px; }
.overview-problem-filters .ant-input-affix-wrapper { flex: 1 1 220px; max-inline-size: 320px; }
.overview-problem-filters .ant-select { flex: 0 1 154px; max-inline-size: 100%; }
.overview-problems { margin: 8px 0 0; padding: 0; list-style: none; }
.overview-problems li { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; padding-block: 6px; border-bottom: 1px solid var(--console-border); }
.overview-problems li:last-child { border-bottom: 0; }
.overview-problems code, .overview-problems strong { min-inline-size: 0; overflow-wrap: anywhere; }
.overview-problems .ant-btn { max-inline-size: 100%; block-size: auto; padding-inline: 0; text-align: start; white-space: normal; overflow-wrap: anywhere; }
@container (min-width: 950px) {
  .overview-charts.has-history { grid-template-columns: minmax(0, 1fr) minmax(0, 1.45fr); }
}
@media (max-width: 767px) {
  .activity-overview, .overview-charts { gap: 12px; }
  .overview-toolbar .ant-btn { min-block-size: 44px; }
  .overview-updated { gap: 3px 12px; }
  .overview-config-summary div { padding-inline: 8px; }
}
</style>
