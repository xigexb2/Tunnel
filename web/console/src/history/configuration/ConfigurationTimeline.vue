<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import ListPagination from '../../lists/ListPagination.vue'
import { listPageSizes } from '../../lists/useListPage'
import HistoryRecords from '../HistoryRecords.vue'
import HistoryTimestamp from '../HistoryTimestamp.vue'
import { ApiError } from '../../api'
import { loadConfigurationHistory, type ConfigurationEvent, type ConfigurationFilters, type ConfigurationPage } from './api'
import { configurationAction, configurationKeywordCodes, configurationKind, configurationPhase, configurationPhases, configurationResult } from './labels'

const props = defineProps<{ event: ConfigurationEvent }>()
const emit = defineEmits<{ close: [] }>()
const response = ref<ConfigurationPage>()
const error = ref('')
const loading = ref(false)
const keyword = ref('')
const phase = ref<ConfigurationFilters['phase']>()
const filters = ref<ConfigurationFilters>({})
let pending: AbortController | undefined

function resourceLabel(row: ConfigurationEvent) {
  return row.resource_name || '未知资源'
}

function clientLabel(row: ConfigurationEvent) {
  if (row.kind === 'endpoint') return row.resource_name || row.resource || '未知端点'
  return row.device_name || (row.device ? '未知客户端' : '—')
}

async function load(page = response.value?.page ?? 1, size = response.value?.page_size ?? listPageSizes[0]) {
  pending?.abort()
  const request = new AbortController()
  pending = request
  loading.value = true
  error.value = ''
  try {
    const data = await loadConfigurationHistory({ ...filters.value, operation_id: props.event.operation_id }, page, size, request.signal)
    if (!request.signal.aborted) response.value = data
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '读取操作时间线失败'
  } finally {
    if (pending === request) loading.value = false
  }
}

function search() {
  filters.value = { keyword: keyword.value, keyword_codes: configurationKeywordCodes(keyword.value), phase: phase.value }
  void load(1)
}

onMounted(() => void load())
onUnmounted(() => pending?.abort())
</script>

<template>
  <BusinessDrawer modal title="配置记录详情" :width="820" @close="emit('close')">
    <dl class="configuration-event">
      <div><dt>动作</dt><dd>{{ configurationAction(event.action) }} · {{ configurationKind(event.kind) }}</dd></div>
      <div><dt>发生时间</dt><dd><HistoryTimestamp :value="event.at" /></dd></div>
      <div><dt>阶段</dt><dd><a-tag :color="configurationPhase(event.phase).color">{{ configurationPhase(event.phase).text }}</a-tag></dd></div>
      <div><dt>版本</dt><dd>{{ event.revision }}</dd></div>
      <div><dt>归属</dt><dd>{{ event.owner }}</dd></div>
      <div><dt>资源</dt><dd>{{ resourceLabel(event) }}</dd></div>
      <div class="configuration-event-wide"><dt>客户端/端点</dt><dd>{{ clientLabel(event) }}</dd></div>
      <div class="configuration-event-wide"><dt>操作 ID</dt><dd><code>{{ event.operation_id }}</code></dd></div>
      <div v-if="event.session" class="configuration-event-wide"><dt>客户端会话</dt><dd><code>{{ event.session }}</code></dd></div>
      <div class="configuration-event-wide"><dt>结果</dt><dd>{{ configurationResult(event) }}</dd></div>
    </dl>
    <details class="configuration-codes">
      <summary>原始状态码</summary>
      <dl class="configuration-event">
        <div><dt>资源类型代码</dt><dd><code>{{ event.kind }}</code></dd></div>
        <div><dt>动作代码</dt><dd><code>{{ event.action }}</code></dd></div>
        <div><dt>阶段代码</dt><dd><code>{{ event.phase }}</code></dd></div>
        <div v-if="event.result"><dt>结果代码</dt><dd><code>{{ event.result }}</code></dd></div>
      </dl>
    </details>
    <h3 class="timeline-heading">操作时间线</h3>
    <div class="tools">
      <a-input-search v-model:value="keyword" allow-clear aria-label="搜索操作阶段"
        placeholder="搜索阶段、结果或客户端" :maxlength="96" @search="search" />
      <a-select v-model:value="phase" :options="configurationPhases" allow-clear aria-label="阶段" placeholder="全部阶段" @change="search" />
      <a-button :loading="loading" @click="load()">刷新</a-button>
    </div>
    <a-alert v-if="error" class="timeline-alert" type="error" :message="error" show-icon />
    <HistoryRecords :items="response?.items ?? []" :loading="loading" empty="暂无匹配的阶段记录">
      <template #record="{ row }">
        <div class="history-record-header">
            <a-tag :color="configurationPhase(row.phase).color">{{ configurationPhase(row.phase).text }}</a-tag>
            <HistoryTimestamp :value="row.at" />
        </div>
        <dl class="history-record-fields">
          <div><dt>版本</dt><dd>{{ row.revision }}</dd></div>
          <div v-if="row.device || row.kind === 'endpoint'" class="history-record-full"><dt>客户端/端点</dt><dd>{{ clientLabel(row) }}</dd></div>
          <div v-if="row.session" class="history-record-full"><dt>客户端会话</dt><dd>{{ row.session }}</dd></div>
          <div v-if="row.result" class="history-record-full"><dt>结果</dt><dd>{{ configurationResult(row) }}</dd></div>
        </dl>
      </template>
    </HistoryRecords>
    <ListPagination v-if="response" :page="response.page" :page-size="response.page_size" :total="response.total" :disabled="loading" @change="load" />
  </BusinessDrawer>
</template>

<style scoped>
.configuration-event {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 200px), 1fr));
  gap: 8px 16px;
  margin: 0 0 18px;
  padding: 12px;
  background: var(--console-surface-muted);
  border: 1px solid var(--console-border);
  border-radius: 8px;
}
.configuration-event > div { min-inline-size: 0; }
.configuration-event-wide { grid-column: 1 / -1; }
.configuration-event dt { color: var(--console-muted); }
.configuration-event dd { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
.configuration-codes { margin-block-end: 18px; }
.configuration-codes summary { cursor: pointer; }
.configuration-codes .configuration-event { margin-block: 8px 0; }
.timeline-heading { margin: 0 0 8px; font-size: 16px; }
.timeline-alert { margin-block-end: 12px; }
</style>
