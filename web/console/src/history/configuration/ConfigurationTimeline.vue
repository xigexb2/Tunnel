<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { TabPane, Tabs } from 'ant-design-vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import ListPagination from '../../lists/ListPagination.vue'
import { listPageSizes } from '../../lists/useListPage'
import { dateTime } from '../api'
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
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取操作时间线失败'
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
  <BusinessDrawer :title="`${configurationAction(event.action)} · ${configurationKind(event.kind)}`"
    description="配置履历" :width="860" @close="emit('close')">
    <template #summary>
      <a-descriptions :column="1" size="small">
        <a-descriptions-item label="操作 ID"><code>{{ event.operation_id }}</code></a-descriptions-item>
        <a-descriptions-item label="配置对象">{{ event.resource }}</a-descriptions-item>
      </a-descriptions>
    </template>
    <Tabs>
      <TabPane key="stages" tab="操作阶段">
        <div class="tools">
          <a-input-search v-model:value="keyword" allow-clear aria-label="搜索操作阶段"
            placeholder="搜索阶段、结果或客户端" :maxlength="96" @search="search" />
          <a-select v-model:value="phase" :options="configurationPhases" allow-clear aria-label="阶段" placeholder="全部阶段" @change="search" />
          <a-button :loading="loading" @click="load()">刷新</a-button>
        </div>
        <a-alert v-if="error" class="timeline-alert" type="error" :message="error" show-icon />
        <business-table :data="response?.items ?? []" :loading="loading" empty-text="暂无匹配的阶段记录" :first-row="((response?.page ?? 1) - 1) * (response?.page_size ?? 10)">
          <vxe-column title="发生时间" min-width="170"><template #default="{ row }">{{ dateTime(row.at) }}</template></vxe-column>
          <vxe-column title="阶段" min-width="128"><template #default="{ row }">
            <a-tag :color="configurationPhase(row.phase).color">{{ configurationPhase(row.phase).text }}</a-tag>
          </template></vxe-column>
          <vxe-column field="revision" title="版本" min-width="84" show-overflow />
          <vxe-column field="device" title="客户端" min-width="140" show-overflow />
          <vxe-column field="session" title="客户端会话" min-width="130" show-overflow />
          <vxe-column title="结果" min-width="135" show-overflow><template #default="{ row }">{{ configurationResult(row.result) }}</template></vxe-column>
        </business-table>
        <ListPagination v-if="response" :page="response.page" :page-size="response.page_size" :total="response.total" :disabled="loading" @change="load" />
      </TabPane>
    </Tabs>
  </BusinessDrawer>
</template>

<style scoped>
code { overflow-wrap: anywhere; }
.timeline-alert { margin-block-end: 12px; }
</style>
