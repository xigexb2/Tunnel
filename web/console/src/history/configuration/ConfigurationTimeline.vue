<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import ListPagination from '../../lists/ListPagination.vue'
import { listPageSizes } from '../../lists/useListPage'
import { dateTime } from '../api'
import { loadConfigurationHistory, type ConfigurationEvent, type ConfigurationPage } from './api'
import { configurationAction, configurationKind, configurationPhase, configurationResult } from './labels'

const props = defineProps<{ event: ConfigurationEvent }>()
const emit = defineEmits<{ close: [] }>()
const response = ref<ConfigurationPage>()
const error = ref('')
const loading = ref(false)
let pending: AbortController | undefined

async function load(page = 1, size = response.value?.page_size ?? listPageSizes[0]) {
  pending?.abort()
  const request = new AbortController()
  pending = request
  loading.value = true
  error.value = ''
  try {
    const data = await loadConfigurationHistory({ operation_id: props.event.operation_id }, page, size, request.signal)
    if (!request.signal.aborted) response.value = data
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取操作时间线失败'
  } finally {
    if (pending === request) loading.value = false
  }
}

onMounted(() => void load())
onUnmounted(() => pending?.abort())
</script>

<template>
  <a-modal :open="true" title="操作时间线" :footer="null" :width="720" @cancel="emit('close')">
    <a-descriptions :column="1" size="small" bordered>
      <a-descriptions-item label="操作 ID"><code class="timeline-code">{{ event.operation_id }}</code></a-descriptions-item>
      <a-descriptions-item label="配置对象">{{ configurationKind(event.kind) }} · {{ event.resource }}</a-descriptions-item>
    </a-descriptions>
    <a-alert v-if="error" class="timeline-alert" type="error" :message="error" show-icon />
    <a-spin :spinning="loading">
      <ol v-if="response?.items.length" class="timeline-stages" aria-label="操作阶段，最新优先">
        <li v-for="(row, index) in response.items" :key="`${row.at}/${row.phase}/${index}`">
          <div class="timeline-stage">
            <a-tag :color="configurationPhase(row.phase).color">{{ configurationPhase(row.phase).text }}</a-tag>
            <time :datetime="new Date(row.at).toISOString()">{{ dateTime(row.at) }}</time>
          </div>
          <div class="timeline-detail">{{ configurationAction(row.action) }} · 版本 {{ row.revision }} · {{ configurationResult(row.result) }}</div>
          <div v-if="row.device" class="timeline-detail">设备 <code>{{ row.device }}</code></div>
          <div v-if="row.session" class="timeline-detail">设备会话 <code>{{ row.session }}</code></div>
        </li>
      </ol>
      <p v-else-if="!loading && !error">暂无阶段记录</p>
    </a-spin>
    <div class="timeline-footer">
      <a-button size="small" :loading="loading" @click="load(response?.page)">刷新</a-button>
      <ListPagination v-if="response" :page="response.page" :page-size="response.page_size" :total="response.total" @change="load" />
    </div>
  </a-modal>
</template>

<style scoped>
.timeline-code, .timeline-detail { overflow-wrap: anywhere; }
.timeline-alert { margin-block-start: 12px; }
.timeline-stages { margin: 14px 0; padding: 0 0 0 15px; border-inline-start: 1px solid var(--console-border); list-style: none; }
.timeline-stages li { margin-block-end: 12px; }
.timeline-stage { display: flex; align-items: center; flex-wrap: wrap; gap: 4px; }
.timeline-detail { margin-block: 4px 0; color: var(--console-muted); }
.timeline-footer { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
</style>
