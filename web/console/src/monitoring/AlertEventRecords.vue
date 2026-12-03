<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'
import { Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import { eventLabels, phaseLabels, severityOptions, when, type EventKind } from '../notifications/api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { useCompactContent } from '../layout/useCompactContent'
import ListPagination from '../lists/ListPagination.vue'
import RecordTime from '../lists/RecordTime.vue'
import { alertEvents, type AlertEvent, type AlertEventSeverity, type AlertEventStatus } from './alert-api'
import './records.css'

const props = defineProps<{ revision?: number }>()
const compact = useCompactContent()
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
const details = ref<AlertEvent>()
const busy = ref(false)
const error = ref('')
let request: AbortController | undefined

function duration(seconds: number | null) {
  if (seconds == null) return '—'
  if (seconds < 60) return seconds + ' 秒'
  if (seconds < 3600) return Math.floor(seconds / 60) + ' 分 ' + (seconds % 60) + ' 秒'
  return Math.floor(seconds / 3600) + ' 小时 ' + Math.floor(seconds % 3600 / 60) + ' 分'
}

function severityLabel(value: AlertEventSeverity) {
  return severityOptions.find(option => option.value === value)?.label ?? '未知级别'
}

function statusLabel(value: AlertEventStatus) {
  return statuses.find(option => option.value === value)?.label
    ?? (Object.hasOwn(phaseLabels, value) ? phaseLabels[value] : '未知状态')
}

function eventTypeLabel(value: EventKind) {
  return Object.hasOwn(eventLabels, value) ? eventLabels[value] : '未知告警事件'
}

function eventLabel(row: AlertEvent) {
  return row.rule_name || eventTypeLabel(row.event_type)
}

async function load(nextPage: number, size: number) {
  request?.abort()
  const controller = new AbortController()
  request = controller
  busy.value = true
  error.value = ''
  try {
    const filter = { since: since.value, severity: severity.value, status: status.value, keyword: keyword.value || undefined }
    const data = await alertEvents(filter, nextPage, size, controller.signal)
    if (controller.signal.aborted) return
    const lastPage = Math.max(1, Math.ceil(data.total / data.page_size))
    if (data.page > lastPage) {
      await load(lastPage, size)
      return
    }
    result.value = data
    page.value = data.page
    pageSize.value = data.page_size
  } catch (reason) {
    if (!controller.signal.aborted) {
      error.value = reason instanceof Error ? reason.message : '无法读取告警事件'
      result.value = undefined
    }
  } finally {
    if (request === controller) busy.value = false
  }
}

function refresh(nextPage = page.value) {
  since.value = Math.floor(Date.now() / 1000) - range.value
  void load(nextPage, pageSize.value)
}

function changePage(nextPage: number, size: number) {
  void load(size === pageSize.value ? nextPage : 1, size)
}

watch([range, severity, status], () => refresh(1))
watch(() => props.revision, () => refresh())

function search() {
  keyword.value = keywordDraft.value.trim()
  refresh(1)
}
onMounted(() => refresh())
onUnmounted(() => request?.abort())
</script>

<template>
  <section class="monitor-records" aria-labelledby="monitor-alert-events">
    <header class="monitor-records__header">
      <div>
        <h2 id="monitor-alert-events">告警事件</h2>
        <p>网关运行告警的触发及恢复记录</p>
      </div>
      <a-button :loading="busy" @click="refresh()">刷新</a-button>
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
      <business-table custom-selection :data="result?.events ?? []" :loading="busy" :row-config="{ keyField: 'id' }"
        :empty-text="error ? '告警事件读取失败' : '没有符合筛选条件的告警事件'" :first-row="((page) - 1) * (pageSize)">
        <vxe-column title="告警" field="title" :min-width="compact ? 116 : 165">
          <template #default="{ row }">
            <span class="monitor-records__text">{{ row.title }}</span>
            <div v-if="compact" class="monitor-records__row-meta">
              <RecordTime :seconds="row.occurred_at" />
              <span class="monitor-records__badge" :data-tone="severityTones[(row as AlertEvent).severity]">{{ severityLabel(row.severity) }}</span>
              <span class="monitor-records__badge" :data-tone="row.status === 'resolved' ? 'ok' : 'warn'">{{ statusLabel(row.status) }}</span>
            </div>
          </template>
        </vxe-column>
        <vxe-column v-if="!compact" title="时间" width="144">
          <template #default="{ row }"><RecordTime :seconds="row.occurred_at" /></template>
        </vxe-column>
        <vxe-column v-if="!compact" title="级别" width="96">
          <template #default="{ row }"><span class="monitor-records__badge" :data-tone="severityTones[(row as AlertEvent).severity]">{{ severityLabel(row.severity) }}</span></template>
        </vxe-column>
        <vxe-column v-if="!compact" title="状态" width="96">
          <template #default="{ row }"><span class="monitor-records__badge" :data-tone="row.status === 'resolved' ? 'ok' : 'warn'">{{ statusLabel(row.status) }}</span></template>
        </vxe-column>
        <vxe-column v-if="!compact" title="持续时长" min-width="108">
          <template #default="{ row }">{{ duration(row.duration_secs) }}</template>
        </vxe-column>
        <vxe-column title="操作" width="72" fixed="right">
          <template #default="{ row }"><a-button type="link" @click="details = row">详情</a-button></template>
        </vxe-column>
      </business-table>
      <ListPagination :page="page" :page-size="pageSize" :total="result?.total ?? 0" :disabled="busy" @change="changePage" />
    </div>
    <BusinessDrawer v-if="details" modal title="告警详情" :description="details.title" @close="details = undefined">
      <template #summary>
        <div class="monitor-records__summary">
          <span>{{ when(details.occurred_at) }}</span>
          <span class="monitor-records__badge" :data-tone="severityTones[details.severity]">{{ severityLabel(details.severity) }}</span>
          <span class="monitor-records__badge" :data-tone="details.status === 'resolved' ? 'ok' : 'warn'">{{ statusLabel(details.status) }}</span>
        </div>
      </template>
      <a-tabs>
        <a-tab-pane key="content" tab="告警详情">
          <dl class="monitor-records__facts">
            <div><dt>规则</dt><dd>{{ eventLabel(details) }}</dd></div>
            <div><dt>事件</dt><dd>{{ eventTypeLabel(details.event_type) }}</dd></div>
            <div><dt>资源</dt><dd>{{ details.resource || '—' }}</dd></div>
          </dl>
          <pre class="monitor-records__message">{{ details.body || '暂无补充详情' }}</pre>
        </a-tab-pane>
        <a-tab-pane key="time" tab="时间信息">
          <dl class="monitor-records__facts">
            <div><dt>触发时间</dt><dd>{{ when(details.active_since) }}</dd></div>
            <div><dt>记录时间</dt><dd>{{ when(details.occurred_at) }}</dd></div>
            <div><dt>持续时长</dt><dd>{{ duration(details.duration_secs) }}</dd></div>
          </dl>
        </a-tab-pane>
      </a-tabs>
    </BusinessDrawer>
  </section>
</template>

<style scoped>
.alert-search { align-self: end; justify-self: start; }
</style>
