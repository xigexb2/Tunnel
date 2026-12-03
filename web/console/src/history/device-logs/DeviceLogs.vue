<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { Switch } from 'ant-design-vue'
import { ApiError, type Client } from '../../api'
import { readEvents } from '../../console-events'
import { useCompactContent } from '../../layout/useCompactContent'
import ListPagination from '../../lists/ListPagination.vue'
import { listPageSizes, matchesKeyword, useListPage } from '../../lists/useListPage'
import { dateTime } from '../api'
import DeviceLogDetail from './DeviceLogDetail.vue'
import { deviceLiveLogs, deviceLogHistory, downloadDeviceLogs, type DeviceLog, type DeviceLogHistory, type DeviceLogPage, type LogCursor } from './api'

const props = defineProps<{ device: Client }>()
const compact = useCompactContent()
const liveRows = ref<DeviceLog[]>([])
const history = ref<DeviceLogHistory>()
const detail = ref<DeviceLog>()
const keyword = ref('')
const submittedKeyword = ref('')
const level = ref('')
const batch = ref(0)
const following = ref(false)
const busy = ref(false)
const downloading = ref(false)
const error = ref('')
const downloadError = ref('')
const liveDropped = ref(0)
const prunedDuringFollow = ref(0n)
const downloadScope = new AbortController()
let latestSeen: LogCursor | undefined
let request: AbortController | undefined
let stream: AbortController | undefined

const levels: Record<string, { text: string; color?: string }> = {
  info: { text: '信息', color: 'blue' }, warn: { text: '警告', color: 'orange' }, error: { text: '错误', color: 'red' },
}
const levelOptions = [{ value: '', label: '全部级别' }, ...Object.entries(levels).map(([value, item]) => ({ value, label: item.text }))]
const events: Record<string, string> = {
  control_connected: '客户端控制连接已建立', control_disconnected: '客户端控制连接已断开',
  runtime_applied: '客户端扩展配置已应用', runtime_apply_failed: '客户端扩展配置应用失败',
  visitor_config_rejected: '客户端拒绝访问配置', identity_rotated: '客户端身份已轮换',
  identity_rotation_failed: '客户端身份轮换失败', work_relay_failed: '工作中继失败',
  work_target_unavailable: '业务目标不可达', log_records_dropped: '客户端日志缓冲区已满',
}

function eventLabel(event: string) {
  return Object.hasOwn(events, event) ? events[event] : '未知日志事件'
}

function logLevel(level: string) {
  return Object.hasOwn(levels, level) ? levels[level] : { text: '未知级别' }
}

const live = useListPage(
  () => liveRows.value.filter(row => (!level.value || row.level === level.value)
    && matchesKeyword(submittedKeyword.value, row.event, eventLabel(row.event), row.level, logLevel(row.level).text)),
  () => [submittedKeyword.value, level.value, batch.value],
)
const page = computed(() => following.value ? live.page.value : history.value?.page ?? 1)
const pageSize = computed(() => following.value ? live.pageSize.value : history.value?.page_size ?? listPageSizes[0])
const total = computed(() => following.value ? live.total.value : history.value?.total ?? 0)
const visibleRows = computed(() => following.value ? live.visibleRows.value : history.value?.items ?? [])
const retainedDropped = computed(() => following.value ? liveDropped.value : history.value?.retained_dropped ?? 0)

async function loadHistory(index = history.value?.page ?? 1, size = history.value?.page_size ?? listPageSizes[0]) {
  request?.abort()
  const active = new AbortController()
  request = active
  busy.value = true
  error.value = ''
  try {
    const filters = { keyword: submittedKeyword.value, level: level.value, page: index, pageSize: size }
    let result = await deviceLogHistory(props.device.id, filters, active.signal)
    const lastPage = Math.max(1, Math.ceil(result.total / size))
    if (index > lastPage) result = await deviceLogHistory(props.device.id, { ...filters, page: lastPage }, active.signal)
    if (!active.signal.aborted) history.value = result
  } catch (reason) {
    if (active.signal.aborted) return
    if (reason instanceof ApiError && [401, 403, 404].includes(reason.status)) {
      history.value = undefined
      detail.value = undefined
    }
    error.value = reason instanceof Error ? reason.message : '读取客户端日志失败'
  } finally {
    if (request === active) busy.value = false
  }
}

function search(value: string) {
  submittedKeyword.value = value.trim()
  if (!following.value) void loadHistory(1)
}

function filterLevel(value: unknown) {
  level.value = typeof value === 'string' ? value : ''
  if (!following.value) void loadHistory(1)
}

function setPage(index: number, size: number) {
  if (following.value) live.setPage(index, size)
  else void loadHistory(size === pageSize.value ? index : 1, size)
}

function applyLivePage(page: DeviceLogPage, append: boolean, cursor?: string) {
  liveDropped.value = page.retained_dropped ?? 0
  if (append) {
    prunedDuringFollow.value += BigInt(page.pruned_since_after ?? '0')
    latestSeen = cursor ?? page.items.at(-1)?.cursor ?? page.latest_cursor ?? latestSeen
    const current = new Set(page.items.map(item => String(item.cursor)))
    const oldest = BigInt(page.oldest_cursor ?? 0)
    const retained = liveRows.value.filter(item => BigInt(item.cursor) >= oldest && !current.has(String(item.cursor)))
    liveRows.value = [...page.items].reverse().concat(retained).slice(0, 100)
    return
  }
  latestSeen = cursor ?? page.items[0]?.cursor ?? page.latest_cursor ?? 0
  liveRows.value = page.items
  batch.value++
}

function follow(enabled: boolean) {
  following.value = enabled
  stream?.abort()
  request?.abort()
  busy.value = false
  if (!enabled) {
    void loadHistory()
    return
  }
  liveRows.value = []
  liveDropped.value = 0
  prunedDuringFollow.value = 0n
  error.value = ''
  latestSeen = undefined
  stream = new AbortController()
  void followStream(stream.signal)
}

async function followStream(signal: AbortSignal) {
  let reconnect: ReturnType<typeof setTimeout> | undefined
  let retry = 1_000
  signal.addEventListener('abort', () => clearTimeout(reconnect), { once: true })
  const path = '/clients/' + encodeURIComponent(props.device.id) + '/logs/events'
  async function connect() {
    if (signal.aborted) return
    try {
      await readEvents(path, latestSeen === undefined ? undefined : String(latestSeen), signal, (event, cursor, data) => {
        if (event === 'access_changed') throw new ApiError(403, '客户端日志访问权限已变更')
        if (event !== 'logs' && event !== 'log_snapshot' && event !== 'log_reset') return
        error.value = ''
        retry = 1_000
        applyLivePage(JSON.parse(data) as DeviceLogPage, event === 'logs', cursor)
      })
    } catch (reason) {
      if (signal.aborted) return
      if (rejectLiveAccess(reason)) return
      const after = latestSeen
      try {
        const page = await deviceLiveLogs(props.device.id, after, signal)
        if (signal.aborted) return
        error.value = ''
        applyLivePage(page, after !== undefined)
      } catch (fallback) {
        if (signal.aborted || rejectLiveAccess(fallback)) return
        error.value = fallback instanceof Error ? fallback.message : '读取客户端日志失败'
      }
    }
    if (signal.aborted) return
    reconnect = setTimeout(() => void connect(), retry)
    retry = Math.min(retry * 2, 12_000)
  }
  await connect()
}

function rejectLiveAccess(reason: unknown) {
  if (!(reason instanceof ApiError) || ![401, 403, 404].includes(reason.status)) return false
  stream?.abort()
  following.value = false
  history.value = undefined
  liveRows.value = []
  detail.value = undefined
  error.value = reason.message
  return true
}

async function download() {
  if (downloading.value) return
  downloading.value = true
  downloadError.value = ''
  try {
    await downloadDeviceLogs(props.device.id, downloadScope.signal)
  } catch (reason) {
    if (!downloadScope.signal.aborted) downloadError.value = reason instanceof Error ? reason.message : '客户端日志下载失败'
  } finally { downloading.value = false }
}

onMounted(() => void loadHistory())
onUnmounted(() => {
  stream?.abort()
  request?.abort()
  downloadScope.abort()
})
</script>

<template>
  <section aria-label="客户端日志">
    <div class="device-log-toolbar">
      <a-space wrap>
        <label for="device-log-follow">实时跟随</label>
        <Switch id="device-log-follow" aria-label="实时跟随" :checked="following" @update:checked="value => follow(value === true)" />
        <a-button :disabled="following" :loading="busy" @click="loadHistory()">刷新</a-button>
        <a-button :loading="downloading" @click="download">下载 JSONL</a-button>
      </a-space>
    </div>
    <div class="device-log-filters">
      <a-input-search v-model:value="keyword" :placeholder="following ? '搜索实时记录' : '搜索全部保留日志'"
        aria-label="搜索客户端日志" :maxlength="128" allow-clear @search="search" />
      <a-select :value="level" :options="levelOptions" aria-label="日志级别" @update:value="filterLevel" />
    </div>
    <a-alert v-if="error || downloadError" class="device-log-error" type="error" :message="error || downloadError" show-icon />
    <a-space v-if="retainedDropped || prunedDuringFollow" direction="vertical" class="device-log-error" role="status">
      <span v-if="retainedDropped">当前保留日志记录了客户端丢弃 {{ retainedDropped.toLocaleString('zh-CN') }} 条待上报事件。</span>
      <span v-if="prunedDuringFollow">实时跟随期间，{{ prunedDuringFollow.toLocaleString('zh-CN') }} 条未读记录已超出网关保留范围。</span>
    </a-space>
    <div aria-label="客户端日志列表" :aria-busy="busy && !following">
      <business-table :data="visibleRows" :loading="busy && !following" :row-config="{ keyField: 'cursor' }"
        stripe custom-selection empty-text="暂无匹配的客户端日志" :first-row="(page - 1) * pageSize">
        <vxe-column title="事件" min-width="150">
          <template #default="{ row }">
            <a-button type="link" class="device-log-event" aria-haspopup="dialog" @click="detail = row">
              {{ eventLabel(row.event) }}
            </a-button>
            <div v-if="compact" class="device-log-meta">
              <a-tag :color="logLevel(row.level).color">{{ logLevel(row.level).text }}</a-tag>
              <time class="device-log-time">{{ dateTime(row.occurred_at * 1000) }}</time>
            </div>
          </template>
        </vxe-column>
        <vxe-column v-if="!compact" title="级别" width="74">
          <template #default="{ row }">
            <a-tag :color="logLevel(row.level).color">{{ logLevel(row.level).text }}</a-tag>
          </template>
        </vxe-column>
        <vxe-column v-if="!compact" title="上报时间" width="128">
          <template #default="{ row }"><time class="device-log-time">{{ dateTime(row.happened_at).replace(/ (?=\d{1,2}:)/, '\n') }}</time></template>
        </vxe-column>
        <vxe-column v-if="!compact" title="客户端事件时间" width="128">
          <template #default="{ row }"><time class="device-log-time">{{ dateTime(row.occurred_at * 1000).replace(/ (?=\d{1,2}:)/, '\n') }}</time></template>
        </vxe-column>
        <vxe-column v-if="!compact" title="客户端丢弃数" width="105">
          <template #default="{ row }">{{ row.dropped || '—' }}</template>
        </vxe-column>
      </business-table>
    </div>
    <ListPagination :page="page" :page-size="pageSize" :total="total" :disabled="busy" @change="setPage" />
    <DeviceLogDetail v-if="detail" :log="detail" :event-label="eventLabel(detail.event)"
      :level-label="logLevel(detail.level).text" :level-color="logLevel(detail.level).color"
      @close="detail = undefined" />
  </section>
</template>

<style scoped>
.device-log-toolbar, .device-log-error, .device-log-filters { margin-block-end: 12px; }
.device-log-filters { display: flex; flex-wrap: wrap; gap: 8px; }
.device-log-filters :deep(.ant-input-search) { flex: 1 1 210px; max-inline-size: 320px; }
.device-log-filters :deep(.ant-select) { min-inline-size: 110px; }
.device-log-event {
  max-inline-size: 100%;
  block-size: auto;
  padding: 0;
  white-space: normal;
  overflow-wrap: anywhere;
  text-align: start;
}
.device-log-meta {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  column-gap: 8px;
  row-gap: 4px;
  margin-block-start: 4px;
  color: var(--console-muted);
  font-size: 12px;
}
.device-log-meta :deep(.ant-tag) { margin-inline-end: 0; }
.device-log-time {
  white-space: pre-line;
  overflow-wrap: normal;
  font-variant-numeric: tabular-nums;
}
.device-log-meta .device-log-time { white-space: nowrap; }
</style>
