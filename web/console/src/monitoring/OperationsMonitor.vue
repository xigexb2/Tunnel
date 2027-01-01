<script setup lang="ts">
import { byteDisplayUnit, byteParts, formatBytes, formatDuration, formatLatency, formatNumber } from '../display/quantities'
import { computed, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import ConsoleIcon from '../layout/ConsoleIcon.vue'
import TrafficChart from '../overview/TrafficChart.vue'
import MonitoringBars from './MonitoringBars.vue'
import { getRuntime, type RuntimeSample } from './runtime-api'

const minutes = ref(60)
const interval = ref(15)
const sample = shallowRef<RuntimeSample>()
const pending = ref(false)
const error = ref('')
const ranges = [
  { value: 5, label: '近 5 分钟' }, { value: 15, label: '近 15 分钟' },
  { value: 30, label: '近 30 分钟' }, { value: 60, label: '近 1 小时' },
  { value: 360, label: '近 6 小时' }, { value: 1440, label: '近 24 小时' },
]
const refreshOptions = [
  { value: 0, label: '手动刷新' }, { value: 15, label: '每 15 秒刷新' },
  { value: 30, label: '每 30 秒刷新' }, { value: 60, label: '每分钟刷新' },
]
const time = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const chartTime = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit' })
let request: AbortController | undefined

async function refresh() {
  if (pending.value) return
  const controller = new AbortController()
  request = controller
  pending.value = true
  try {
    const snapshot = await getRuntime(minutes.value, controller.signal)
    if (request === controller) {
      sample.value = snapshot
      error.value = ''
    }
  } catch (reason) {
    if (!controller.signal.aborted) error.value = reason instanceof Error ? reason.message : '监控数据读取失败'
  } finally {
    if (request === controller) {
      request = undefined
      pending.value = false
    }
  }
}

function abort() {
  request?.abort()
  request = undefined
  pending.value = false
}

function refreshVisible() {
  if (interval.value && document.visibilityState === 'visible') void refresh()
}

watch(minutes, () => {
  abort()
  sample.value = undefined
  void refresh()
})
watch(interval, (seconds, _, cleanup) => {
  if (!seconds) return
  const timer = window.setInterval(refreshVisible, seconds * 1000)
  cleanup(() => window.clearInterval(timer))
}, { immediate: true })
onMounted(() => {
  void refresh()
  document.addEventListener('visibilitychange', refreshVisible)
})
onUnmounted(() => {
  abort()
  document.removeEventListener('visibilitychange', refreshVisible)
})

const requests = computed(() => sample.value?.requests)
const resources = computed(() => sample.value?.resources)
const gateway = computed(() => sample.value?.gateway)
const throughput = computed(() => sample.value?.throughput)
const hasThroughput = computed(() => throughput.value?.trend.some(point => point.upload_bytes_per_second !== null))
const throughputLabels = computed(() => labelsFor(throughput.value?.trend ?? []))
const throughputPoints = computed(() => (throughput.value?.trend ?? []).map(point => ({
  label: chartTime.format(point.at_ms),
  value: point.upload_bytes_per_second === null || point.download_bytes_per_second === null
    ? undefined
    : { in: point.upload_bytes_per_second, out: point.download_bytes_per_second },
})))
const health = computed(() => {
  if (error.value) return { text: '刷新失败', tone: 'danger' }
  if (!sample.value) return { text: '采样中', tone: 'waiting' }
  return sample.value.health === 'ready' ? { text: '就绪', tone: 'success' } : { text: '降级', tone: 'danger' }
})
const format = (value?: number | null, suffix = '') => value == null ? '—' : formatNumber(value, 1) + suffix
const uptime = computed(() => formatDuration(sample.value ? sample.value.uptime_seconds * 1000 : undefined))
const memoryUnit = computed(() => byteDisplayUnit(Math.max(resources.value?.memory_used_bytes ?? 0, resources.value?.memory_total_bytes ?? 0)))
function memory(value?: number | null) {
  const result = byteParts(value, memoryUnit.value)
  return result.unit ? result.value + ' ' + result.unit : result.value
}
const success = computed(() => requests.value?.total ? requests.value.success * 100 / requests.value.total : null)
const entries = computed(() => requests.value?.trend ?? [])
const chartLabels = computed(() => labelsFor(entries.value))
function labelsFor(points: readonly { at_ms: number }[]) {
  return [points[0], points[Math.floor((points.length - 1) / 2)], points.at(-1)]
    .map(point => point ? chartTime.format(point.at_ms) : undefined)
}
const requestTrend = computed(() => entries.value.map(point => ({
  label: chartTime.format(point.at_ms),
  value: { in: BigInt(point.requests), out: BigInt(point.client_errors + point.server_errors) },
})))
const errorTrend = computed(() => entries.value.map(point => ({
  label: chartTime.format(point.at_ms),
  value: { in: BigInt(point.client_errors), out: BigInt(point.server_errors) },
})))
const histogram = computed(() => (requests.value?.histogram ?? []).map((bucket, index, buckets) => {
  const start = buckets[index - 1]?.upper_ms ?? 0
  return { label: bucket.upper_ms === null ? `> ${start} ms` : `${start}–${bucket.upper_ms} ms`, count: bucket.count }
}))
const statuses = computed(() => (requests.value?.statuses ?? [])
  .filter(item => item.status >= 400)
  .map(item => ({ label: String(item.status), count: item.count })))
const requestDirections = { in: '请求', out: '错误' }
const errorDirections = { in: '客户端 4xx', out: '服务端 5xx' }
</script>

<template>
  <section class="operations-monitor" aria-label="运维监控">
    <section class="monitor-panel">
      <header class="monitor-heading">
        <div>
          <h2><ConsoleIcon name="activity" /> 实时运行状态</h2>
          <div class="monitor-refresh-state">
            <i :class="health.tone" />{{ health.text }}
            <time v-if="sample" :datetime="new Date(sample.sampled_at_ms).toISOString()">
              · 更新于 {{ time.format(sample.sampled_at_ms) }}
            </time>
          </div>
        </div>
        <div class="monitor-controls">
          <a-select v-model:value="minutes" :options="ranges" aria-label="监控时间范围" />
          <a-select v-model:value="interval" :options="refreshOptions" aria-label="监控刷新频率" />
          <a-button :loading="pending" @click="refresh">
            <template #icon><ConsoleIcon v-if="!pending" name="sync" /></template>
            刷新
          </a-button>
          <slot name="actions" />
        </div>
      </header>
      <a-alert v-if="error" class="monitor-error" type="error" show-icon :message="error" />
      <div class="monitor-status-grid">
        <article class="monitor-tile health-tile">
          <div class="health-ring" :class="health.tone"><strong>{{ health.text }}</strong><small>服务状态</small></div>
          <dl class="monitor-details">
            <div><dt>数据库</dt><dd>{{ sample ? (sample.database_ready ? '可用' : '不可用') : '—' }}</dd></div>
            <div><dt>运行时长</dt><dd>{{ uptime }}</dd></div>
          </dl>
        </article>
        <div class="monitor-tile-group">
          <article class="monitor-tile">
            <h3>管理 API 请求</h3><strong class="monitor-value">{{ format(requests?.total) }}</strong>
            <div class="monitor-note">成功 {{ format(requests?.success) }} 次</div>
          </article>
          <article class="monitor-tile">
            <h3>管理 API 成功率</h3><strong class="monitor-value success">{{ format(success, '%') }}</strong>
            <progress v-if="success !== null" :value="success" max="100" aria-label="管理 API 成功率" />
            <div v-else class="monitor-note">{{ requests ? '所选时段无请求' : '等待采样' }}</div>
          </article>
          <article class="monitor-tile">
            <h3>客户端错误</h3><strong class="monitor-value">{{ format(requests?.client_errors) }}</strong>
            <div class="monitor-note">HTTP 4xx</div>
          </article>
          <article class="monitor-tile">
            <h3>服务端错误</h3><strong class="monitor-value" :class="{ danger: requests?.server_errors }">
              {{ format(requests?.server_errors) }}</strong>
            <div class="monitor-note">HTTP 5xx</div>
          </article>
          <article class="monitor-tile">
            <h3>平均请求时长</h3><strong class="monitor-value">{{ formatLatency(requests?.avg_ms) }}</strong>
            <div class="monitor-note">管理 API 响应</div>
          </article>
          <article class="monitor-tile">
            <h3>请求时长 P99</h3><strong class="monitor-value">{{ formatLatency(requests?.p99_ms) }}</strong>
            <div class="monitor-note">P50 {{ formatLatency(requests?.p50_ms) }} · P95 {{ formatLatency(requests?.p95_ms) }}</div>
            <div class="monitor-note">最长 {{ formatLatency(requests?.peak_ms) }}</div>
          </article>
        </div>
        <div class="monitor-tile-group">
          <article class="monitor-tile"><h3>系统 CPU</h3><strong>{{ format(resources?.cpu_percent, '%') }}</strong></article>
          <article class="monitor-tile">
            <h3>系统内存</h3><strong>{{ memory(resources?.memory_used_bytes) }}</strong>
            <div class="monitor-note">总量 {{ memory(resources?.memory_total_bytes) }}</div>
          </article>
          <article class="monitor-tile"><h3>Tunnel CPU</h3><strong>{{ format(resources?.process_cpu_percent, '%') }}</strong></article>
          <article class="monitor-tile"><h3>Tunnel 常驻内存</h3><strong>{{ formatBytes(resources?.process_memory_bytes) }}</strong></article>
        </div>
      </div>
    </section>

    <div class="monitor-chart-grid">
      <section class="monitor-panel">
        <h2><ConsoleIcon name="devices" /> 并发与待处理任务</h2>
        <dl class="monitor-details gateway-details">
          <div><dt>在线客户端</dt><dd>{{ format(gateway?.online_devices) }}</dd></div>
          <div><dt>在线提供端</dt><dd>{{ format(gateway?.online_providers) }}</dd></div>
          <div><dt>活跃会话</dt><dd>{{ format(gateway?.active_sessions) }}</dd></div>
          <div><dt>活跃 UDP 会话</dt><dd>{{ format(gateway?.active_udp_sessions) }}</dd></div>
          <div><dt>待处理转发任务</dt><dd>{{ format(gateway?.pending_work) }}</dd></div>
          <div><dt>已观测转发路由</dt><dd>{{ format(gateway?.observed_routes) }}</dd></div>
          <div><dt>Endpoint 总数</dt><dd>{{ format(gateway?.endpoint_total) }}</dd></div>
          <div><dt>Endpoint 在线</dt><dd>{{ format(gateway?.endpoint_online) }}</dd></div>
          <div><dt>Endpoint 离线</dt><dd>{{ format(gateway?.endpoint_offline) }}</dd></div>
          <div><dt>Endpoint 已停用</dt><dd>{{ format(gateway?.endpoint_disabled) }}</dd></div>
          <div><dt>系统累计上行</dt><dd>{{ formatBytes(gateway?.upload_bytes) }}</dd></div>
          <div><dt>系统累计下行</dt><dd>{{ formatBytes(gateway?.download_bytes) }}</dd></div>
          <div><dt>Endpoint 上行</dt><dd>{{ formatBytes(gateway?.endpoint_upload_bytes) }}</dd></div>
          <div><dt>Endpoint 下行</dt><dd>{{ formatBytes(gateway?.endpoint_download_bytes) }}</dd></div>
          <div v-if="!gateway?.endpoint_traffic_available" class="monitor-details__note">
            <dt>端点流量口径</dt><dd>等待 Endpoint 数据面计量</dd>
          </div>
        </dl>
      </section>
      <section class="monitor-panel monitor-throughput">
        <h2><ConsoleIcon name="traffic" /> 中继吞吐趋势</h2>
        <TrafficChart :points="throughputPoints" :labels="throughputLabels" unit="B/s" show-latest
          :status="hasThroughput ? '' : '等待中继采样'" />
      </section>
      <section class="monitor-panel monitor-wide">
        <h2><ConsoleIcon name="traffic" /> 请求与错误趋势</h2>
        <TrafficChart :points="requestTrend" :labels="chartLabels" :series-labels="requestDirections" unit="次" tone="requests"
          :status="requests?.total ? '' : '暂无请求样本'" />
      </section>
      <section class="monitor-panel">
        <h2><ConsoleIcon name="activity" /> 请求时长分布</h2>
        <MonitoringBars :rows="requests?.total ? histogram : []" label="请求时长分布" empty="所选时段暂无请求" />
      </section>
      <section class="monitor-panel">
        <h2><ConsoleIcon name="activity" /> 错误状态分布</h2>
        <MonitoringBars :rows="statuses" label="按 HTTP 状态码统计错误" empty="所选时段无错误样本" tone="danger" />
      </section>
      <section class="monitor-panel">
        <h2><ConsoleIcon name="traffic" /> 错误趋势</h2>
        <TrafficChart :points="errorTrend" :labels="chartLabels" :series-labels="errorDirections" unit="次" tone="errors"
          :status="statuses.length ? '' : '暂无错误样本'" />
      </section>
    </div>
    <slot />
  </section>
</template>

<style scoped src="./operations-monitor.css"></style>
