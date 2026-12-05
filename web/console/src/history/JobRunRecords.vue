<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue'
import { ApiError } from '../api'
import { formatDuration } from '../display/quantities'
import ListPagination from '../lists/ListPagination.vue'
import { listPageSizes, matchesKeyword } from '../lists/useListPage'
import HistoryRecords from './HistoryRecords.vue'
import HistoryTimestamp from './HistoryTimestamp.vue'
import {
  jobName, jobNames, jobRunElapsed, jobRunStatus, jobRunStatuses, jobRunTrigger, jobRunTriggers, loadJobRuns,
  type JobRun, type JobRunFilters, type JobRunPage,
} from './api'

const props = defineProps<{ jobId?: string }>()
const emit = defineEmits<{ detail: [row: JobRun] }>()
const keyword = ref('')
const status = ref<string>()
const trigger = ref<string>()
const response = ref<JobRunPage>()
const loading = ref(false)
const error = ref('')
const submitted = ref<JobRunFilters>({})
const codes = [...Object.entries(jobNames), ...Object.entries(jobRunStatuses), ...Object.entries(jobRunTriggers)]
const options = (labels: Record<string, string>) => Object.entries(labels).map(([value, label]) => ({ value, label }))
const statusOptions = options(jobRunStatuses).filter(option => option.value !== 'abandoned')
const triggerOptions = options(jobRunTriggers)
let pending: AbortController | undefined

async function load(page = response.value?.page ?? 1, size = response.value?.page_size ?? listPageSizes[0]) {
  pending?.abort()
  const request = new AbortController()
  pending = request
  const filters = { ...submitted.value, job_id: props.jobId }
  loading.value = true
  error.value = ''
  try {
    let result = await loadJobRuns(filters, page, size, request.signal)
    const last = Math.max(1, Math.ceil(result.total / size))
    if (page > last) result = await loadJobRuns(filters, last, size, request.signal)
    if (pending === request) response.value = result
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '读取执行记录失败'
  } finally {
    if (pending === request) {
      pending = undefined
      loading.value = false
    }
  }
}

function search() {
  const query = keyword.value.trim()
  submitted.value = {
    keyword: query,
    keyword_codes: query ? codes.filter(([, label]) => matchesKeyword(query, label)).map(([code]) => code).join(',') : undefined,
    status: status.value,
    trigger_type: trigger.value,
  }
  void load(1)
}

watch(() => props.jobId, search, { immediate: true })
onUnmounted(() => pending?.abort())
defineExpose({ refresh: () => load() })
</script>

<template>
  <div class="tools">
    <a-input-search v-model:value="keyword" allow-clear aria-label="搜索执行记录"
      placeholder="搜索任务、运行 ID 或结果" :maxlength="96" @search="search" />
    <a-select v-model:value="status" :options="statusOptions" allow-clear aria-label="执行状态"
      placeholder="全部状态" @change="search" />
    <a-select v-model:value="trigger" :options="triggerOptions" allow-clear aria-label="触发方式"
      placeholder="全部触发方式" @change="search" />
    <a-button :loading="loading" @click="load()">刷新</a-button>
  </div>
  <a-alert v-if="error" :message="error" type="error" show-icon />
  <HistoryRecords :items="response?.items ?? []" :row-key="row => row.id" :loading="loading"
    empty="暂无匹配的执行记录" :table-min-width="jobId ? 650 : 805">
    <template #table>
      <business-table :data="response?.items ?? []" :loading="loading" :row-config="{ keyField: 'id' }"
        empty-text="暂无匹配的执行记录" :first-row="((response?.page ?? 1) - 1) * (response?.page_size ?? 10)" custom-selection>
        <vxe-column v-if="!jobId" title="任务" min-width="155"><template #default="{ row }">{{ jobName(row.job_id) }}</template></vxe-column>
        <vxe-column title="触发方式" width="105"><template #default="{ row }">{{ jobRunTrigger(row.trigger_type) }}</template></vxe-column>
        <vxe-column title="开始时间（北京时间）" min-width="188"><template #default="{ row }"><HistoryTimestamp :value="row.started_at" /></template></vxe-column>
        <vxe-column title="耗时" min-width="145" align="right"><template #default="{ row }">{{ formatDuration(jobRunElapsed(row)) }}</template></vxe-column>
        <vxe-column title="状态" width="100"><template #default="{ row }">
          <a-tag :color="row.status === 'success' ? 'green' : row.status === 'failed' ? 'red' : 'default'">{{ jobRunStatus(row.status) }}</a-tag>
        </template></vxe-column>
        <vxe-column title="操作" width="78"><template #default="{ row }"><a-button type="link" size="small" @click="emit('detail', row)">详情</a-button></template></vxe-column>
      </business-table>
    </template>
    <template #record="{ row }">
      <div class="history-record-header">
        <strong v-if="!jobId">{{ jobName(row.job_id) }}</strong>
        <a-tag :color="row.status === 'success' ? 'green' : row.status === 'failed' ? 'red' : 'default'">{{ jobRunStatus(row.status) }}</a-tag>
        <a-button type="link" size="small" @click="emit('detail', row)">详情</a-button>
      </div>
      <dl class="history-record-fields">
        <div><dt>开始时间</dt><dd><HistoryTimestamp :value="row.started_at" /></dd></div>
        <div><dt>触发方式</dt><dd>{{ jobRunTrigger(row.trigger_type) }}</dd></div>
        <div><dt>耗时</dt><dd>{{ formatDuration(jobRunElapsed(row)) }}</dd></div>
      </dl>
    </template>
  </HistoryRecords>
  <ListPagination v-if="response" :page="response.page" :page-size="response.page_size" :total="response.total" :disabled="loading" @change="load" />
</template>
