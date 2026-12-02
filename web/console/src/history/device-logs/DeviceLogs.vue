<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { Switch } from 'ant-design-vue'
import { ApiError, type Client } from '../../api'
import { readEvents } from '../../console-events'
import { dateTime } from '../api'
import { deviceLogs, downloadDeviceLogs, type DeviceLog, type DeviceLogPage, type LogCursor } from './api'

const props = defineProps<{ device: Client }>()
const emit = defineEmits<{ close: [] }>()
const rows = ref<DeviceLog[]>([])
const following = ref(false)
const busy = ref(false)
const downloading = ref(false)
const hasEarlier = ref(false)
const olderPage = ref(false)
const error = ref('')
const downloadError = ref('')
const retainedDropped = ref(0)
const prunedDuringFollow = ref(0n)
const downloadScope = new AbortController()
let latestSeen: LogCursor | undefined
let request: AbortController | undefined
let stream: AbortController | undefined

const levels = {
  info: { text: '信息', color: 'blue' }, warn: { text: '警告', color: 'orange' }, error: { text: '错误', color: 'red' },
}
const events: Record<string, string> = {
  control_connected: '客户端控制连接已建立', control_disconnected: '客户端控制连接已断开',
  runtime_applied: '客户端扩展配置已应用', runtime_apply_failed: '客户端扩展配置应用失败',
  visitor_config_rejected: '客户端拒绝访问配置', identity_rotated: '客户端身份已轮换',
  identity_rotation_failed: '客户端身份轮换失败', work_relay_failed: '工作中继失败',
  work_target_unavailable: '业务目标不可达', log_records_dropped: '客户端日志缓冲区已满',
}

function eventLabel(event: string) {
  return Object.hasOwn(events, event) ? events[event] : event
}

async function load(mode: 'latest' | 'earlier' | 'follow') {
  if (busy.value) return
  const before = mode === 'earlier' ? rows.value.at(-1)?.cursor : undefined
  if (mode === 'earlier' && before === undefined) return
  const after = mode === 'follow' ? latestSeen : undefined
  const active = new AbortController()
  request = active
  busy.value = true
  error.value = ''
  try {
    const page = await deviceLogs(props.device.id, { after, before }, active.signal)
    if (active.signal.aborted) return
    applyPage(page, after !== undefined ? 'follow' : mode === 'earlier' ? 'earlier' : 'latest')
  } catch (reason) {
    if (active.signal.aborted) return
    if (reason instanceof ApiError && [401, 403, 404].includes(reason.status)) rows.value = []
    error.value = reason instanceof Error ? reason.message : '读取客户端日志失败'
  } finally {
    if (request === active) busy.value = false
  }
}

function applyPage(page: DeviceLogPage, mode: 'latest' | 'earlier' | 'follow', cursor?: string) {
  retainedDropped.value = page.retained_dropped ?? 0
  if (mode === 'follow') {
    prunedDuringFollow.value += BigInt(page.pruned_since_after ?? '0')
    latestSeen = cursor ?? page.items.at(-1)?.cursor ?? page.latest_cursor ?? latestSeen
    const current = new Set(page.items.map(item => String(item.cursor)))
    const oldest = BigInt(page.oldest_cursor ?? 0)
    const retained = rows.value.filter(item => BigInt(item.cursor) >= oldest && !current.has(String(item.cursor)))
    const updated = [...page.items].reverse().concat(retained)
    const last = updated.at(-1)
    hasEarlier.value = updated.length > 100 || (last !== undefined && BigInt(last.cursor) > oldest)
    rows.value = updated.slice(0, 100)
    return
  }
  if (mode !== 'earlier') latestSeen = cursor ?? page.items[0]?.cursor ?? page.latest_cursor ?? 0
  if (mode === 'earlier' && !page.items.length) {
    hasEarlier.value = false
    return
  }
  rows.value = page.items
  hasEarlier.value = page.has_more
  olderPage.value = mode === 'earlier'
}

function follow(enabled: boolean) {
  following.value = enabled
  stream?.abort()
  request?.abort()
  busy.value = false
  if (!enabled) return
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
        applyPage(JSON.parse(data) as DeviceLogPage, event === 'logs' ? 'follow' : 'latest', cursor)
      })
    } catch (reason) {
      if (signal.aborted) return
      if (reason instanceof ApiError && (reason.status === 401 || reason.status === 403)) {
        follow(false)
        error.value = reason.message
        rows.value = []
        return
      }
      await load('follow')
    }
    if (signal.aborted) return
    reconnect = setTimeout(() => void connect(), retry)
    retry = Math.min(retry * 2, 12_000)
  }
  await connect()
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

onMounted(() => void load('latest'))
onUnmounted(() => {
  stream?.abort()
  request?.abort()
  downloadScope.abort()
})
</script>

<template>
  <a-modal :open="true" :title="`客户端日志 · ${device.label}`" :footer="null" :width="840" @cancel="emit('close')">
    <div class="device-log-toolbar">
      <a-space wrap>
        <label for="device-log-follow">实时跟随</label>
        <Switch id="device-log-follow" aria-label="实时跟随" :checked="following" @update:checked="value => follow(value === true)" />
        <a-button :disabled="following || busy" @click="load('latest')">{{ olderPage ? '回到最新' : '刷新' }}</a-button>
        <a-button :loading="downloading" @click="download">下载 JSONL</a-button>
      </a-space>
    </div>
    <a-alert v-if="error || downloadError" class="device-log-error" type="error" :message="error || downloadError" show-icon />
    <a-space v-if="retainedDropped || prunedDuringFollow" direction="vertical" class="device-log-error" role="status">
      <span v-if="retainedDropped">当前保留日志记录了客户端丢弃 {{ retainedDropped.toLocaleString('zh-CN') }} 条待上报事件。</span>
      <span v-if="prunedDuringFollow">实时跟随期间，{{ prunedDuringFollow.toLocaleString('zh-CN') }} 条未读记录已超出网关保留范围。</span>
    </a-space>
    <div aria-label="客户端日志列表" :aria-busy="busy && !following">
      <vxe-table :data="rows" :loading="busy && !following" :row-config="{ keyField: 'cursor' }" stripe empty-text="暂无客户端日志">
        <vxe-column title="上报时间" min-width="169"><template #default="{ row }">{{ dateTime(row.happened_at) }}</template></vxe-column>
        <vxe-column title="客户端事件时间" min-width="169"><template #default="{ row }">{{ dateTime(row.occurred_at * 1000) }}</template></vxe-column>
        <vxe-column title="级别" width="82"><template #default="{ row }">
          <a-tag :color="levels[row.level as keyof typeof levels]?.color">{{ levels[row.level as keyof typeof levels]?.text ?? row.level }}</a-tag>
        </template></vxe-column>
        <vxe-column title="事件" min-width="160" show-overflow><template #default="{ row }">{{ eventLabel(row.event) }}</template></vxe-column>
        <vxe-column title="客户端丢弃数" width="100"><template #default="{ row }">{{ row.dropped || '—' }}</template></vxe-column>
      </vxe-table>
    </div>
    <a-button class="device-log-earlier" v-if="hasEarlier" :disabled="following || busy" @click="load('earlier')">查看更早日志</a-button>
  </a-modal>
</template>

<style scoped>
.device-log-toolbar, .device-log-error { margin-block-end: 12px; }
.device-log-earlier { margin-block-start: 12px; }
</style>
