<script setup lang="ts">
import { byteDisplayUnit, byteParts, formatCount, formatDuration } from '../display/quantities'
import { computed, onMounted, onUnmounted, reactive, ref, shallowRef, watch } from 'vue'
import { ApiError, type Account, type Client } from '../api'
import ListCursorPagination from '../lists/ListCursorPagination.vue'
import { listPageSizes } from '../lists/useListPage'
import HistoryRecords from './HistoryRecords.vue'
import HistoryTimestamp from './HistoryTimestamp.vue'
import { dateTime, exportReport, loadReport, type Period, type Report, type ReportQuery, type ReportRow } from './api'
import { useConsole } from '../store'
import { getEndpoints } from '../endpoints/api'

const props = defineProps<{ accounts: Account[]; devices: Client[]; account: Account }>()
const consoleState = useConsole()
const canExport = computed(() => consoleState.can('traffic.export'))
const shanghaiDate = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Asia/Shanghai', dateStyle: 'short' })
const now = Date.now()
const day = 86_400_000
const filters = reactive({
  period: 'day' as Period,
  dimension: 'account' as ReportQuery['dimension'],
  source: 'relay' as ReportQuery['source'],
  order: 'newest' as ReportQuery['order'],
  owner: undefined as string | undefined,
  device: undefined as string | undefined,
  resource: '',
  keyword: '',
  from: shanghaiDate.format(now - 6 * day),
  until: shanghaiDate.format(now),
})
const periods = [
  { label: '分钟', value: 'minute' }, { label: '小时', value: 'hour' },
  { label: '日', value: 'day' }, { label: '月', value: 'month' },
]
const orders = [{ label: '最新在前', value: 'newest' }, { label: '最早在前', value: 'oldest' }]
const baseDimensions = [
  { label: '全局', value: 'global' }, { label: '账号', value: 'account' }, { label: '客户端', value: 'device' },
]
const attributes = {
  credential: { label: '凭据版本', placeholder: '客户端 ID/版本' },
  mapping: { label: '穿透业务', placeholder: '/业务路径' },
  endpoint: { label: '端点', placeholder: '端点编号' },
  node: { label: '网关节点', placeholder: '节点名称' },
}
function resourceField(dimension: ReportQuery['dimension'] | undefined) {
  if (dimension === 'credential' || dimension === 'mapping' || dimension === 'endpoint' || dimension === 'node') return attributes[dimension]
}
const dimensions = computed(() => filters.source === 'direct' ? baseDimensions.filter(item => item.value === 'account' || item.value === 'device') : [
  ...baseDimensions,
  ...Object.entries(attributes).map(([value, item]) => ({ value, label: item.label })),
])
const resourceFilter = computed(() => resourceField(filters.dimension))
watch(() => filters.source, source => {
  if (source === 'direct' && !['account', 'device'].includes(filters.dimension)) filters.dimension = 'account'
})
watch(() => filters.dimension, () => { filters.resource = '' })
const sources = [{ label: '服务端中继', value: 'relay' }, { label: '客户端直连', value: 'direct' }]
const ownerOptions = computed(() => props.accounts.map(row => ({ label: row.username, value: row.username })))
const deviceOptions = computed(() => props.devices.map(row => ({ label: row.label, value: row.id })))
const deviceLabels = computed(() => new Map(props.devices.map(row => [row.id, row.label])))
const endpointOptions = ref<{ label: string; value: string }[]>([])
const endpointLabels = computed(() => new Map(endpointOptions.value.map(row => [row.value, row.label])))
const showDevices = computed(() => filters.dimension === 'device' && (!filters.owner || filters.owner === props.account.username))
const report = shallowRef<Report>()
const lastQuery = shallowRef<ReportQuery>()
const loading = ref(false)
const downloading = ref(false)
const error = ref('')
const pageIndex = ref(0)
const pageSize = ref<number>(listPageSizes[0])
let cursors: string[] = []
const lifetime = new AbortController()
let downloadRequest: AbortController | undefined
const rows = computed(() => report.value?.rows ?? [])
const trafficUnit = computed(() => {
  // 同页上下行采用同一单位，使不同时段和方向可直接比较。
  let largest = 0n
  for (const bytes of [report.value?.totals?.bytes_up, report.value?.totals?.bytes_down]) {
    if (bytes) largest = largest > BigInt(bytes) ? largest : BigInt(bytes)
  }
  for (const { bytes_up, bytes_down } of rows.value) {
    for (const bytes of [bytes_up, bytes_down]) {
      if (bytes === null) continue
      const amount = BigInt(bytes)
      if (amount > largest) largest = amount
    }
  }
  return byteDisplayUnit(largest)
})
const nextCursor = computed(() => report.value?.has_more ? report.value.next_cursor : null)
const directReport = computed(() => lastQuery.value?.source === 'direct')
const attributeReport = computed(() => resourceField(lastQuery.value?.dimension))
const tableMinWidth = computed(() => {
  const base = directReport.value ? 860 : 800
  if (attributeReport.value) return base + 200
  return lastQuery.value?.dimension === 'device' ? base + 180 : base
})
const collection = computed(() => report.value?.collection)
const filtersChanged = computed(() => Boolean(lastQuery.value)
  && JSON.stringify(query()) !== JSON.stringify(lastQuery.value))
const receivedCount = (value: string | null) => value === null ? '未收到' : formatCount(value)
const datagramCount = (value: string) => formatCount(value) + ' 个'
function attributeValue(row: ReportRow) {
  if (lastQuery.value?.dimension !== 'endpoint') return row.resource || '—'
  return endpointLabels.value.get(row.resource ?? '') ?? row.resource ?? '—'
}

function traffic(value: string | null) {
  if (value === null) return '未收到'
  const { value: amount, unit } = byteParts(value, trafficUnit.value)
  return amount + ' ' + unit
}

const exactBytes = (value: string | null) => value === null ? undefined : formatCount(value) + ' B'
const totalTraffic = (value: string | undefined) => {
  if (!value) return '0 B'
  const { value: amount, unit } = byteParts(value, trafficUnit.value)
  return amount + ' ' + unit
}

function reportingLabel(row: ReportRow) {
  if (row.reporting === 'endpoint_unreported' || row.bytes_up === null) return '缺少流量上报'
  if (row.reporting === 'endpoint_unsettled' || (row.unsettled && row.unsettled !== '0')) return '已上报，有未结算连接'
  if (row.provider_mismatched && row.provider_mismatched !== '0') {
    return `${receivedCount(row.provider_mismatched)} 条双端核对不一致`
  }
  if (row.provider_matched && row.provider_matched !== '0') {
    return `${receivedCount(row.provider_matched)} 条双端核对一致`
  }
  return '已收到上报'
}

function query(): ReportQuery | null {
  let from = Date.parse(filters.from + 'T00:00:00+08:00')
  const endOfDay = Date.parse(filters.until + 'T00:00:00+08:00')
  if (!Number.isFinite(from) || !Number.isFinite(endOfDay) || from > endOfDay) {
    return null
  }
  let until = endOfDay + day
  if (filters.period === 'month') {
    // 月度结果按上海月初存储，查询覆盖所选日期触及的完整月份
    from = Date.parse(filters.from.slice(0, 7) + '-01T00:00:00+08:00')
    const [year, month] = filters.until.split('-').map(Number)
    until = Date.UTC(year!, month!, 1) - 8 * 3_600_000
  }
  return {
    period: filters.period,
    dimension: filters.dimension,
    source: filters.source,
    order: filters.order,
    owner: filters.owner,
    device: showDevices.value ? filters.device : undefined,
    resource: resourceFilter.value ? filters.resource?.trim() || undefined : undefined,
    keyword: filters.keyword.trim() || undefined,
    from,
    until,
  }
}

async function load() {
  if (loading.value || downloading.value) return
  const submitted = query()
  if (!submitted) {
    error.value = '请选择开始日期和结束日期，开始日期不能晚于结束日期'
    return
  }
  await showPage(submitted, 0, undefined, true)
}

async function showPage(submitted: ReportQuery, index: number, cursor?: string, reset = false, size = pageSize.value) {
  error.value = ''
  loading.value = true
  try {
    const result = await loadReport(submitted, size, cursor, lifetime.signal)
    if (lifetime.signal.aborted) return
    if (reset) cursors = []
    else if (index > 0 && cursor) cursors[index - 1] = cursor
    report.value = result
    lastQuery.value = submitted
    pageIndex.value = index
    pageSize.value = size
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '无法查询流量报表，请稍后重试'
  } finally {
    loading.value = false
  }
}

function changePage(direction: -1 | 1) {
  if (!lastQuery.value || filtersChanged.value || loading.value || downloading.value) return
  const index = pageIndex.value + direction
  if (index < 0) return
  const cursor = direction === 1 ? nextCursor.value : cursors[index - 1]
  if (index > 0 && !cursor) return
  return showPage(lastQuery.value, index, cursor ?? undefined)
}

function resize(size: number) {
  if (!lastQuery.value || filtersChanged.value || loading.value || downloading.value) return
  return showPage(lastQuery.value, 0, undefined, true, size)
}

function refresh() {
  if (loading.value || downloading.value) return
  if (!lastQuery.value || filtersChanged.value) return load()
  return showPage(lastQuery.value, pageIndex.value, cursors[pageIndex.value - 1])
}

async function download() {
  if (!canExport.value || !lastQuery.value || filtersChanged.value || loading.value || downloading.value) return
  const request = new AbortController()
  downloadRequest = request
  downloading.value = true
  error.value = ''
  try {
    await exportReport(lastQuery.value, request.signal)
  } catch (reason) {
    if (!request.signal.aborted) {
      error.value = reason instanceof Error && reason.name === 'TimeoutError'
        ? '导出超时，请缩小日期范围后重试。'
        : reason instanceof ApiError ? reason.message : '无法下载流量报表，请稍后重试'
    }
  } finally {
    downloadRequest = undefined
    downloading.value = false
  }
}

function cancelDownload() {
  downloadRequest?.abort()
}

onMounted(load)
onMounted(() => {
  void getEndpoints(lifetime.signal).then(response => {
    endpointOptions.value = response.endpoints.map(endpoint => ({
      label: `${endpoint.name}（${endpoint.address}，${endpoint.status === 'online' ? '在线' : '离线'}）`, value: endpoint.id,
    }))
  }).catch(() => undefined)
})
watch(canExport, allowed => { if (!allowed) cancelDownload() })
onUnmounted(() => {
  lifetime.abort()
  cancelDownload()
})
</script>

<template>
  <section class="table-panel" :aria-busy="loading">
    <a-alert v-if="error" :message="error" show-icon type="error" />
    <a-form :model="filters" class="filters" layout="vertical" @finish="load">
      <a-form-item label="关键词">
        <a-input v-model:value="filters.keyword" aria-label="搜索流量记录" placeholder="账号、客户端、资源"
          :maxlength="128" allow-clear />
      </a-form-item>
      <a-form-item label="统计维度">
        <a-select v-model:value="filters.dimension" aria-label="统计维度" :options="dimensions" />
      </a-form-item>
      <a-form-item label="流量来源">
        <a-select v-model:value="filters.source" aria-label="流量来源" :options="sources" />
      </a-form-item>
      <a-form-item label="统计周期" required>
        <a-select v-model:value="filters.period" aria-label="统计周期" :options="periods" />
      </a-form-item>
      <a-form-item label="时间顺序">
        <a-select v-model:value="filters.order" aria-label="时间顺序" :options="orders" />
      </a-form-item>
      <a-form-item v-if="account.role === 'admin'" label="账号">
        <a-select v-model:value="filters.owner" aria-label="筛选账号" :options="ownerOptions" placeholder="所有账号"
          allow-clear show-search option-filter-prop="label" @change="filters.device = undefined" />
      </a-form-item>
      <a-form-item v-if="showDevices" label="客户端">
        <a-select v-model:value="filters.device" aria-label="筛选客户端" :options="deviceOptions" placeholder="所有客户端" allow-clear show-search option-filter-prop="label" />
      </a-form-item>
      <a-form-item v-if="resourceFilter && filters.dimension === 'endpoint'" :label="resourceFilter.label">
        <a-select v-model:value="filters.resource" :options="endpointOptions" :aria-label="resourceFilter.label"
          placeholder="所有 Endpoint" allow-clear show-search option-filter-prop="label" />
      </a-form-item>
      <a-form-item v-else-if="resourceFilter" :label="resourceFilter.label">
        <a-input v-model:value="filters.resource" :aria-label="resourceFilter.label"
          :placeholder="resourceFilter.placeholder" :maxlength="128" allow-clear />
      </a-form-item>
      <a-form-item label="开始日期" required>
        <a-input v-model:value="filters.from" type="date" aria-label="开始日期" />
      </a-form-item>
      <a-form-item label="结束日期" required>
        <a-input v-model:value="filters.until" type="date" aria-label="结束日期" />
      </a-form-item>
      <div class="buttons">
        <a-button html-type="submit" type="primary" :loading="loading" :disabled="downloading">查询</a-button>
        <a-button :loading="loading" :disabled="downloading || filtersChanged" @click="refresh">刷新</a-button>
        <a-button v-if="canExport" :disabled="!lastQuery || filtersChanged || loading" :loading="downloading" @click="download">导出到 CSV</a-button>
        <a-button v-if="downloading" @click="cancelDownload">取消导出</a-button>
      </div>
    </a-form>
    <p v-if="report" class="summary" role="status">
      时区 {{ report.timezone }}
      <template v-if="lastQuery?.period === 'month'"> · 按日期范围覆盖的整月统计</template>
      <template v-if="report.totals"> · 当前筛选合计：上行 {{ totalTraffic(report.totals.bytes_up) }}，下行 {{ totalTraffic(report.totals.bytes_down) }}</template>
    </p>
    <p v-if="collection" class="summary" role="status">
      当前网关最近完成采集 {{ collection.last_completed_at === null ? '暂无记录' : dateTime(collection.last_completed_at, report?.timezone) }}
      <span v-if="collection.scan_age_ms !== null"> · 本轮采集用时 {{ formatDuration(collection.scan_age_ms) }}</span>
      <span v-if="collection.pending_batch_age_ms !== null"> · 待确认批次已等待 {{ formatDuration(collection.pending_batch_age_ms) }}</span>
    </p>
    <a-alert v-if="filtersChanged" message="筛选条件已修改。查询后可导出对应结果。" type="info" show-icon />
    <p v-if="downloading" class="summary" role="status">正在准备所选范围的 CSV 文件。</p>
    <a-alert
      v-if="directReport"
      message="访问端会上报直连流量，流量计入提供服务的客户端。此时间段内尚未提交最终用量的连接显示为未结算。核对计费和执行流量配额时，使用服务端中继。"
      type="info"
      show-icon
    />
    <a-alert v-if="attributeReport" message="新增维度仅显示升级后采集的中继流量。" type="info" show-icon />
    <HistoryRecords :items="rows" :loading="loading" empty="当前范围暂无流量记录" :table-min-width="tableMinWidth">
      <template #table>
        <business-table :data="rows" :loading="loading" stripe empty-text="当前范围暂无流量记录" :first-row="pageIndex * pageSize" custom-selection>
          <vxe-column title="时间桶起点" min-width="166">
            <template #default="{ row }"><HistoryTimestamp :value="row.bucket" :time-zone="report?.timezone" /></template>
          </vxe-column>
          <vxe-column field="owner" title="账号" min-width="110"><template #default="{ row }">{{ row.owner || '全局' }}</template></vxe-column>
          <vxe-column v-if="lastQuery?.dimension === 'device'" title="客户端" min-width="180">
            <template #default="{ row }">{{ deviceLabels.get(row.device) ?? row.device }}</template>
          </vxe-column>
          <vxe-column v-if="attributeReport" :title="attributeReport.label" min-width="200"><template #default="{ row }">{{ attributeValue(row) }}</template></vxe-column>
          <vxe-column title="上行流量" min-width="120" align="right">
            <template #default="{ row }"><span :title="exactBytes(row.bytes_up)">{{ traffic(row.bytes_up) }}</span></template>
          </vxe-column>
          <vxe-column title="下行流量" min-width="120" align="right">
            <template #default="{ row }"><span :title="exactBytes(row.bytes_down)">{{ traffic(row.bytes_down) }}</span></template>
          </vxe-column>
          <vxe-column v-if="directReport" title="未结算连接" min-width="110" align="right">
            <template #default="{ row }">{{ receivedCount(row.unsettled ?? null) }}</template>
          </vxe-column>
          <vxe-column v-if="directReport" title="上报状态" min-width="164">
            <template #default="{ row }">{{ reportingLabel(row) }}</template>
          </vxe-column>
          <vxe-column v-if="!directReport" title="上行报文" min-width="105" align="right"><template #default="{ row }">{{ datagramCount(row.datagrams_up) }}</template></vxe-column>
          <vxe-column v-if="!directReport" title="下行报文" min-width="105" align="right"><template #default="{ row }">{{ datagramCount(row.datagrams_down) }}</template></vxe-column>
        </business-table>
      </template>
      <template #record="{ row }">
        <div class="history-record-header"><HistoryTimestamp :value="row.bucket" :time-zone="report?.timezone" /></div>
        <dl class="history-record-fields">
          <div><dt>账号</dt><dd>{{ row.owner }}</dd></div>
          <div v-if="lastQuery?.dimension === 'device'" class="history-record-full"><dt>客户端</dt><dd>{{ deviceLabels.get(row.device) ?? row.device }}</dd></div>
          <div v-if="attributeReport" class="history-record-full"><dt>{{ attributeReport.label }}</dt><dd>{{ attributeValue(row) }}</dd></div>
          <div><dt>上行流量</dt><dd :title="exactBytes(row.bytes_up)">{{ traffic(row.bytes_up) }}</dd></div>
          <div><dt>下行流量</dt><dd :title="exactBytes(row.bytes_down)">{{ traffic(row.bytes_down) }}</dd></div>
          <template v-if="directReport">
            <div><dt>未结算连接</dt><dd>{{ receivedCount(row.unsettled ?? null) }}</dd></div>
            <div><dt>上报状态</dt><dd>{{ reportingLabel(row) }}</dd></div>
          </template>
          <template v-else>
            <div><dt>上行报文</dt><dd>{{ datagramCount(row.datagrams_up) }}</dd></div>
            <div><dt>下行报文</dt><dd>{{ datagramCount(row.datagrams_down) }}</dd></div>
          </template>
        </dl>
      </template>
    </HistoryRecords>
    <ListCursorPagination v-if="report" :page="pageIndex + 1" :page-size="pageSize" :count="rows.length"
      :has-next="Boolean(nextCursor)" :disabled="filtersChanged || loading || downloading"
      @move="changePage" @resize="resize" />
  </section>
</template>

<style scoped>
.filters { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 138px), 1fr)); gap: 0 12px; align-items: end; }
.filters > * { min-inline-size: 0; }
.buttons { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 24px; grid-column: span 2; }
.summary { color: var(--console-muted); margin: 0 0 10px; }
.ant-alert { margin-bottom: 12px; }
@media (max-width: 500px) {
  .filters .ant-form-item { margin-block-end: 12px; }
  .buttons { grid-column: 1 / -1; margin-bottom: 12px; }
  .buttons .ant-btn { min-block-size: 40px; }
}
</style>
