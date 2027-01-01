<script setup lang="ts">
import { onUnmounted, ref, useId, watch } from 'vue'
import ListPagination from '../../lists/ListPagination.vue'
import { listPageSizes } from '../../lists/useListPage'
import HistoryRecords from '../HistoryRecords.vue'
import HistoryTimestamp from '../HistoryTimestamp.vue'
import ConfigurationTimeline from './ConfigurationTimeline.vue'
import { ApiError } from '../../api'
import { loadConfigurationHistory, type ConfigurationEvent, type ConfigurationFilters, type ConfigurationPage } from './api'
import { configurationAction, configurationKeywordCodes, configurationKind, configurationKinds, configurationPhase, configurationPhases, configurationResult } from './labels'
import { getEndpoints } from '../../endpoints/api'

const props = defineProps<{
  initialFilters?: ConfigurationFilters
  lockedFilters?: Pick<ConfigurationFilters, 'device' | 'resource' | 'endpoint' | 'kind' | 'operation_id'>
}>()
const filters = ref<ConfigurationFilters>({})
const submitted = ref<ConfigurationFilters>({})
const response = ref<ConfigurationPage>()
const pageSize = ref<number>(listPageSizes[0])
const error = ref('')
const loading = ref(false)
const selected = ref<ConfigurationEvent>()
const formId = useId()
const endpointOptions = ref<{ label: string; value: string }[]>([])
let pending: AbortController | undefined

void getEndpoints().then(response => {
  endpointOptions.value = response.endpoints.map(endpoint => ({
    label: `${endpoint.name}（${endpoint.address}，${endpoint.status === 'online' ? '在线' : '离线'}）`,
    value: endpoint.id,
  }))
}).catch(() => undefined)

function resourceLabel(row: ConfigurationEvent) {
  return row.resource_name || '未知资源'
}

function clientLabel(row: ConfigurationEvent) {
  if (row.kind === 'endpoint') return row.resource_name || row.resource || '未知端点'
  return row.device_name || (row.device ? '未知客户端' : '—')
}

async function load(page = response.value?.page ?? 1, size = pageSize.value) {
  pending?.abort()
  const request = new AbortController()
  pending = request
  pageSize.value = size
  loading.value = true
  error.value = ''
  try {
    const data = await loadConfigurationHistory(submitted.value, page, size, request.signal)
    if (!request.signal.aborted) response.value = data
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '加载配置记录失败'
  } finally {
    if (pending === request) loading.value = false
  }
}

function query() {
  submitted.value = { ...filters.value, ...props.lockedFilters, keyword_codes: configurationKeywordCodes(filters.value.keyword) }
  response.value = undefined
  void load(1)
}

function reset() {
  filters.value = { ...props.lockedFilters }
  query()
}

watch([() => JSON.stringify(props.initialFilters), () => JSON.stringify(props.lockedFilters)], () => {
  filters.value = { ...props.initialFilters, ...props.lockedFilters }
  selected.value = undefined
  query()
}, { immediate: true })
onUnmounted(() => pending?.abort())
</script>

<template>
  <section class="table-panel" aria-label="配置记录" :aria-busy="loading">
    <a-form layout="vertical" :model="filters" class="history-filters" @finish="query">
      <a-form-item label="关键字" :html-for="formId + '-keyword'">
        <a-input :id="formId + '-keyword'" v-model:value="filters.keyword" placeholder="资源、客户端、账号或操作 ID" :maxlength="96" allow-clear />
      </a-form-item>
      <a-form-item v-if="!lockedFilters?.kind" label="资源类型" :html-for="formId + '-kind'">
        <a-select :id="formId + '-kind'" v-model:value="filters.kind" :options="configurationKinds" placeholder="全部资源类型" allow-clear />
      </a-form-item>
      <a-form-item v-if="!lockedFilters?.resource && !lockedFilters?.endpoint" label="Endpoint" :html-for="formId + '-endpoint'">
        <a-select :id="formId + '-endpoint'" v-model:value="filters.endpoint" :options="endpointOptions"
          placeholder="全部 Endpoint" allow-clear show-search option-filter-prop="label" />
      </a-form-item>
      <a-form-item label="阶段" :html-for="formId + '-phase'">
        <a-select :id="formId + '-phase'" v-model:value="filters.phase" :options="configurationPhases" placeholder="全部阶段" allow-clear />
      </a-form-item>
      <div class="filter-actions">
        <a-button type="primary" html-type="submit" :disabled="loading">查询</a-button>
        <a-button :loading="loading" @click="load()">刷新</a-button>
        <a-button @click="reset">重置</a-button>
      </div>
    </a-form>
    <div v-if="filters.resource || filters.endpoint || filters.device || filters.operation_id" class="history-scope">
      <a-tag v-if="filters.resource">资源筛选已锁定</a-tag>
      <a-tag v-if="filters.endpoint">Endpoint 筛选已锁定</a-tag>
      <a-tag v-if="filters.device">客户端筛选已锁定</a-tag>
      <a-tag v-if="filters.operation_id">操作时间线已锁定</a-tag>
    </div>
    <a-alert v-if="error" class="history-error" type="error" :message="error" show-icon />
    <HistoryRecords :items="response?.items ?? []" :loading="loading" empty="暂无配置记录" :table-min-width="1180">
      <template #table>
        <business-table :data="response?.items ?? []" :loading="loading" empty-text="暂无配置记录"
          :first-row="((response?.page ?? 1) - 1) * (response?.page_size ?? 10)" custom-selection>
          <vxe-column title="发生时间" min-width="156"><template #default="{ row }"><HistoryTimestamp :value="row.at" /></template></vxe-column>
          <vxe-column field="owner" title="归属" min-width="82" />
          <vxe-column title="资源类型" min-width="98"><template #default="{ row }">{{ configurationKind(row.kind) }}</template></vxe-column>
          <vxe-column title="资源" min-width="160"><template #default="{ row }">{{ resourceLabel(row) }}</template></vxe-column>
          <vxe-column :title="'客户端/端点'" min-width="140"><template #default="{ row }">{{ clientLabel(row) }}</template></vxe-column>
          <vxe-column title="动作" min-width="74"><template #default="{ row }">{{ configurationAction(row.action) }}</template></vxe-column>
          <vxe-column title="版本" field="revision" min-width="70" />
          <vxe-column title="阶段" min-width="128"><template #default="{ row }">
            <a-tag :color="configurationPhase(row.phase).color">{{ configurationPhase(row.phase).text }}</a-tag>
          </template></vxe-column>
          <vxe-column title="结果" min-width="130"><template #default="{ row }">{{ configurationResult(row) }}</template></vxe-column>
          <vxe-column title="操作" width="78"><template #default="{ row }">
            <a-button type="link" size="small" @click="selected = row">详情</a-button>
          </template></vxe-column>
        </business-table>
      </template>
      <template #record="{ row }">
        <div class="history-record-header">
          <strong>{{ configurationAction(row.action) }} · {{ configurationKind(row.kind) }}</strong>
          <a-tag :color="configurationPhase(row.phase).color">{{ configurationPhase(row.phase).text }}</a-tag>
          <a-button type="link" size="small" @click="selected = row">详情</a-button>
        </div>
        <dl class="history-record-fields">
          <div class="history-record-full"><dt>资源</dt><dd>{{ resourceLabel(row) }}</dd></div>
          <div v-if="row.device || row.kind === 'endpoint'" class="history-record-full"><dt>客户端/端点</dt><dd>{{ clientLabel(row) }}</dd></div>
          <div><dt>发生时间</dt><dd><HistoryTimestamp :value="row.at" /></dd></div>
          <div><dt>归属</dt><dd>{{ row.owner }}</dd></div>
          <div><dt>版本</dt><dd>{{ row.revision }}</dd></div>
          <div v-if="row.result" class="history-record-full"><dt>结果</dt><dd>{{ configurationResult(row) }}</dd></div>
        </dl>
      </template>
    </HistoryRecords>
    <ListPagination v-if="response" :page="response.page" :page-size="response.page_size" :total="response.total" :disabled="loading" @change="load" />
    <ConfigurationTimeline v-if="selected" :key="selected.operation_id" :event="selected" @close="selected = undefined" />
  </section>
</template>

<style scoped>
.history-filters {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 168px), 1fr));
  gap: 10px 12px;
  margin-block-end: 14px;
  padding: 12px;
  background: var(--console-surface-muted);
  border-radius: 10px;
}
.history-filters :deep(.ant-form-item) { margin-block-end: 0; }
.filter-actions { display: flex; align-items: flex-end; flex-wrap: wrap; gap: 8px; }
.history-error { margin-block-end: 12px; }
.history-scope { display: flex; flex-wrap: wrap; gap: 6px; margin-block-end: 12px; }
.history-scope :deep(.ant-tag) { max-inline-size: 100%; white-space: normal; overflow-wrap: anywhere; }
@media (max-width: 580px) {
  .filter-actions > button { flex: 1; }
}
</style>
