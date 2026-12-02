<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue'
import ListPagination from '../../lists/ListPagination.vue'
import { listPageSizes } from '../../lists/useListPage'
import { dateTime } from '../api'
import ConfigurationTimeline from './ConfigurationTimeline.vue'
import { loadConfigurationHistory, type ConfigurationEvent, type ConfigurationFilters, type ConfigurationPage } from './api'
import { configurationAction, configurationKeywordCodes, configurationKind, configurationKinds, configurationPhase, configurationPhases, configurationResult } from './labels'

const props = defineProps<{
  initialFilters?: ConfigurationFilters
  lockedFilters?: Pick<ConfigurationFilters, 'device' | 'resource' | 'kind' | 'operation_id'>
}>()
const filters = ref<ConfigurationFilters>({})
const submitted = ref<ConfigurationFilters>({})
const response = ref<ConfigurationPage>()
const pageSize = ref<number>(listPageSizes[0])
const error = ref('')
const loading = ref(false)
const selected = ref<ConfigurationEvent>()
let pending: AbortController | undefined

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
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '查询配置履历失败'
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
  <section class="table-panel" aria-label="配置履历" :aria-busy="loading">
    <a-form layout="vertical" :model="filters" class="history-filters" @finish="query">
      <a-form-item label="关键字" html-for="configuration-keyword">
        <a-input id="configuration-keyword" v-model:value="filters.keyword" placeholder="资源、设备、账号或操作 ID" :maxlength="96" allow-clear />
      </a-form-item>
      <a-form-item v-if="!lockedFilters?.kind" label="资源类型" html-for="configuration-kind">
        <a-select id="configuration-kind" v-model:value="filters.kind" :options="configurationKinds" placeholder="全部资源类型" allow-clear />
      </a-form-item>
      <a-form-item label="阶段" html-for="configuration-phase">
        <a-select id="configuration-phase" v-model:value="filters.phase" :options="configurationPhases" placeholder="全部阶段" allow-clear />
      </a-form-item>
      <div class="filter-actions">
        <a-button type="primary" html-type="submit" :disabled="loading">查询</a-button>
        <a-button :loading="loading" @click="load()">刷新</a-button>
        <a-button @click="reset">重置</a-button>
      </div>
    </a-form>
    <div v-if="filters.resource || filters.device || filters.operation_id" class="history-scope">
      <a-tag v-if="filters.resource">资源 {{ filters.resource }}</a-tag>
      <a-tag v-if="filters.device">设备 {{ filters.device }}</a-tag>
      <a-tag v-if="filters.operation_id">操作 {{ filters.operation_id }}</a-tag>
    </div>
    <a-alert v-if="error" class="history-error" type="error" :message="error" show-icon />
    <business-table :data="response?.items ?? []" :loading="loading" empty-text="暂无配置履历" :first-row="((response?.page ?? 1) - 1) * (response?.page_size ?? 10)">
      <vxe-column title="发生时间" min-width="176"><template #default="{ row }">{{ dateTime(row.at) }}</template></vxe-column>
      <vxe-column field="owner" title="归属" min-width="96" show-overflow />
      <vxe-column title="资源类型" min-width="125"><template #default="{ row }">{{ configurationKind(row.kind) }}</template></vxe-column>
      <vxe-column title="资源标识" field="resource" min-width="160" show-overflow />
      <vxe-column title="设备" min-width="130" show-overflow><template #default="{ row }">{{ row.device || '—' }}</template></vxe-column>
      <vxe-column title="动作" min-width="88"><template #default="{ row }">{{ configurationAction(row.action) }}</template></vxe-column>
      <vxe-column title="版本" field="revision" min-width="80" show-overflow />
      <vxe-column title="阶段" min-width="134"><template #default="{ row }">
        <a-tag :color="configurationPhase(row.phase).color">{{ configurationPhase(row.phase).text }}</a-tag>
      </template></vxe-column>
      <vxe-column title="结果" min-width="125" show-overflow><template #default="{ row }">{{ configurationResult(row.result) }}</template></vxe-column>
      <vxe-column title="详情" width="104"><template #default="{ row }">
        <a-button type="link" size="small" @click="selected = row">查看时间线</a-button>
      </template></vxe-column>
    </business-table>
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
