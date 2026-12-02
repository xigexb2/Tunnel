<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { eventLabels, phaseLabels, severityOptions, when } from '../notifications/api'
import ListPagination from '../lists/ListPagination.vue'
import { alertEvents, type AlertEventSeverity, type AlertEventStatus } from './alert-api'
import './records.css'

const props = defineProps<{ revision?: number }>()
const ranges = [
  { value: 3600, label: '近 1 小时' }, { value: 86_400, label: '近 24 小时' },
  { value: 604_800, label: '近 7 天' }, { value: 2_592_000, label: '近 30 天' },
]
const statuses = [{ value: 'firing', label: '已触发' }, { value: 'resolved', label: '已恢复' }]
const severityTones = { info: 'info', warning: 'warn', critical: 'danger' }
const range = ref(86_400)
const keywordDraft = ref('')
const keyword = ref('')
const severity = ref<AlertEventSeverity>()
const status = ref<AlertEventStatus>()
const since = ref(0)
const page = ref(1)
const pageSize = ref(10)
const result = ref<Awaited<ReturnType<typeof alertEvents>>>()
const busy = ref(false)
const error = ref('')
let request: AbortController | undefined

function duration(seconds: number | null) {
  if (seconds == null) return '—'
  if (seconds < 60) return seconds + ' 秒'
  if (seconds < 3600) return Math.floor(seconds / 60) + ' 分 ' + (seconds % 60) + ' 秒'
  return Math.floor(seconds / 3600) + ' 小时 ' + Math.floor(seconds % 3600 / 60) + ' 分'
}

async function load(nextPage: number, size: number) {
  request?.abort()
  const controller = new AbortController()
  request = controller
  busy.value = true
  error.value = ''
  try {
    const data = await alertEvents({ since: since.value, severity: severity.value, status: status.value, keyword: keyword.value || undefined }, nextPage, size, controller.signal)
    if (!controller.signal.aborted) {
      result.value = data
      page.value = data.page
      pageSize.value = data.page_size
    }
  } catch (reason) {
    if (!controller.signal.aborted) {
      error.value = reason instanceof Error ? reason.message : '无法读取告警事件'
      result.value = undefined
    }
  } finally {
    if (request === controller) busy.value = false
  }
}

function refresh() {
  since.value = Math.floor(Date.now() / 1000) - range.value
  void load(1, pageSize.value)
}

function changePage(nextPage: number, size: number) {
  void load(size === pageSize.value ? nextPage : 1, size)
}

watch([range, severity, status, () => props.revision], refresh)

function search() {
  keyword.value = keywordDraft.value.trim()
  refresh()
}
onMounted(refresh)
onUnmounted(() => request?.abort())
</script>

<template>
  <section class="monitor-records" aria-labelledby="monitor-alert-events">
    <header class="monitor-records__header">
      <div>
        <h2 id="monitor-alert-events">告警事件</h2>
        <p>网关运行告警的触发及恢复记录</p>
      </div>
      <a-button :loading="busy" @click="refresh">刷新</a-button>
    </header>
    <form class="monitor-records__filters" @submit.prevent="search">
      <label>时间范围 <a-select v-model:value="range" aria-label="告警时间范围" :options="ranges" /></label>
      <label>级别 <a-select v-model:value="severity" aria-label="告警级别" :options="severityOptions" allow-clear placeholder="全部级别" /></label>
      <label>状态 <a-select v-model:value="status" aria-label="告警状态" :options="statuses" allow-clear placeholder="全部状态" /></label>
      <label>关键词 <a-input v-model:value="keywordDraft" :maxlength="160" allow-clear placeholder="搜索名称、资源或详情"
        @change="!keywordDraft && keyword && search()" /></label>
      <a-button class="alert-search" type="primary" html-type="submit" :loading="busy">搜索</a-button>
    </form>
    <a-alert v-if="error" class="monitor-records__notice" type="error" show-icon :message="error" />
    <div class="monitor-records__surface" :aria-busy="busy">
      <table v-if="result?.events.length" class="monitor-records__table" aria-label="告警事件记录" role="table">
        <colgroup><col width="150"><col width="90"><col width="88"><col><col width="130"></colgroup>
        <thead role="rowgroup"><tr role="row">
          <th scope="col">时间</th><th scope="col">级别</th><th scope="col">状态</th><th scope="col">告警详情</th><th scope="col">持续时长</th>
        </tr></thead>
        <tbody role="rowgroup">
          <tr v-for="event in result.events" :key="event.id" role="row">
            <td role="cell" data-label="时间">{{ when(event.occurred_at) }}</td>
            <td role="cell" data-label="级别"><div><span class="monitor-records__badge" :data-tone="severityTones[event.severity]">
              {{ severityOptions.find(option => option.value === event.severity)?.label ?? event.severity }}
            </span></div></td>
            <td role="cell" data-label="状态"><div><span class="monitor-records__badge" :data-tone="event.status === 'resolved' ? 'ok' : 'warn'">
              {{ statuses.find(option => option.value === event.status)?.label ?? phaseLabels[event.status] ?? event.status }}
            </span></div></td>
            <td role="cell" data-label="告警详情"><div>
              <strong>{{ event.title }}</strong>
              <p>{{ event.rule_name || eventLabels[event.event_type] }}{{ event.resource ? ' · ' + event.resource : '' }}</p>
              <p v-if="event.body">{{ event.body }}</p>
            </div></td>
            <td role="cell" data-label="持续时长">{{ duration(event.duration_secs) }}</td>
          </tr>
        </tbody>
      </table>
      <div v-else class="monitor-records__empty" role="status">{{ busy ? '正在读取告警事件…' : error ? '告警事件读取失败' : '没有符合筛选条件的告警事件' }}</div>
      <ListPagination :page="page" :page-size="pageSize" :total="result?.total ?? 0" :disabled="busy" @change="changePage" />
    </div>
  </section>
</template>

<style scoped>
.alert-search { align-self: end; justify-self: start; }
</style>
