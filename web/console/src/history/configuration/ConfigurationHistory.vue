<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue'
import { Pagination } from 'ant-design-vue'
import { dateTime } from '../api'
import ConfigurationTimeline from './ConfigurationTimeline.vue'
import { loadConfigurationHistory, type ConfigurationEvent, type ConfigurationFilters, type ConfigurationPage } from './api'
import { configurationAction, configurationKind, configurationKinds, configurationPhase, configurationPhases, configurationResult } from './labels'

const props = defineProps<{ initialFilters?: ConfigurationFilters }>()
const filters = ref<ConfigurationFilters>({})
const submitted = ref<ConfigurationFilters>({})
const response = ref<ConfigurationPage>()
const error = ref('')
const loading = ref(false)
const selected = ref<ConfigurationEvent>()
let pending: AbortController | undefined

async function load(page = 1, size = response.value?.page_size ?? 20) {
  pending?.abort()
  const request = new AbortController()
  pending = request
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
  const size = response.value?.page_size ?? 20
  submitted.value = { ...filters.value }
  response.value = undefined
  void load(1, size)
}

function reset() {
  filters.value = {}
  query()
}

watch(() => props.initialFilters, initial => {
  filters.value = { ...initial }
  selected.value = undefined
  query()
}, { immediate: true })
onUnmounted(() => pending?.abort())
</script>

<template>
  <section class="table-panel" aria-label="配置履历" :aria-busy="loading">
    <a-form layout="vertical" :model="filters" class="history-filters" @finish="query">
      <a-form-item label="资源类型" html-for="configuration-kind">
        <a-select id="configuration-kind" v-model:value="filters.kind" :options="configurationKinds" placeholder="全部资源类型" allow-clear />
      </a-form-item>
      <a-form-item label="资源标识" html-for="configuration-resource">
        <a-input id="configuration-resource" v-model:value="filters.resource" placeholder="映射路径或设备 ID" allow-clear />
      </a-form-item>
      <a-form-item label="设备 ID" html-for="configuration-device">
        <a-input id="configuration-device" v-model:value="filters.device" allow-clear />
      </a-form-item>
      <a-form-item label="操作 ID" html-for="configuration-operation">
        <a-input id="configuration-operation" v-model:value="filters.operation_id" allow-clear />
      </a-form-item>
      <a-form-item label="阶段" html-for="configuration-phase">
        <a-select id="configuration-phase" v-model:value="filters.phase" :options="configurationPhases" placeholder="全部阶段" allow-clear />
      </a-form-item>
      <div class="filter-actions">
        <a-button type="primary" html-type="submit" :loading="loading">查询</a-button>
        <a-button @click="reset">重置</a-button>
      </div>
    </a-form>
    <a-alert v-if="error" class="history-error" type="error" :message="error" show-icon />
    <vxe-table :data="response?.items ?? []" :loading="loading" stripe empty-text="暂无配置履历">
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
      <vxe-column title="详情" width="114"><template #default="{ row }">
        <a-button type="link" size="small" @click="selected = row">查看时间线</a-button>
      </template></vxe-column>
    </vxe-table>
    <div class="history-footer">
      <span v-if="response" role="status">共 {{ response.total }} 条阶段记录</span>
      <Pagination v-if="response && response.total > 0" :current="response.page" :page-size="response.page_size"
        :total="response.total" :page-size-options="['20', '50', '100']" show-size-changer size="small"
        :disabled="loading" @change="load" />
    </div>
    <ConfigurationTimeline v-if="selected" :key="selected.operation_id" :event="selected" @close="selected = undefined" />
  </section>
</template>

<style scoped>
.history-filters { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 168px), 1fr)); gap: 8px 12px; margin-block-end: 12px; }
.history-filters :deep(.ant-form-item) { margin-block-end: 0; }
.filter-actions { display: flex; align-items: flex-end; flex-wrap: wrap; gap: 8px; }
.history-error { margin-block-end: 12px; }
.history-footer { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; margin-top: 12px; color: var(--console-muted); }
</style>
