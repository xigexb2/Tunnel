<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, api, consoleSessionSignal, type Client } from '../api'
import { useCompactContent } from '../layout/useCompactContent'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { useConsole } from '../store'

const props = defineProps<{ clients: Client[]; batch?: boolean }>()
const emit = defineEmits<{ changed: [handledIds: string[]]; close: []; deleted: [] }>()
type DeleteOutcome = { status: 'deleted' | 'missing' | 'failed'; error?: string; detail?: string }
const state = useConsole()
const compact = useCompactContent()
const scope = new AbortController()
const signal = AbortSignal.any([scope.signal, consoleSessionSignal()])
const deleting = ref(false)
const attempted = ref(false)
const outcomes = ref(new Map<string, DeleteOutcome>())
const keyword = ref('')
const client = computed(() => props.clients[0])
const associated = computed(() => {
  const ids = new Set(props.clients.map(item => item.id))
  return state.mappings.filter(mapping => ids.has(mapping.provider))
})
const error = computed(() => outcomes.value.get(client.value.id))
const pending = computed(() => props.clients.filter(({ id }) => {
  const status = outcomes.value.get(id)?.status
  return status === undefined || status === 'failed'
}))
const count = (status: DeleteOutcome['status']) => [...outcomes.value.values()].filter(row => row.status === status).length
const deleted = computed(() => count('deleted'))
const missing = computed(() => count('missing'))
const statusLabels = { deleted: '已删除', missing: '已找不到', failed: '未完成' }
const reviewRows = computed(() => props.clients.map(({ id, label }) => ({ id, label, outcome: outcomes.value.get(id) })))
const rows = useListPage(() => reviewRows.value.filter(({ id, label, outcome }) =>
  matchesKeyword(keyword.value, id, label, outcome && statusLabels[outcome.status], outcome?.error, outcome?.detail)),
  () => keyword.value)

onBeforeUnmount(() => scope.abort())

function failure(reason: unknown): DeleteOutcome {
  if (!(reason instanceof ApiError)) {
    return { status: 'failed', error: '未收到删除结果。列表将刷新，可核对后重试。' }
  }
  switch (reason.status) {
    case 404:
      return { status: 'missing' }
    case 409:
      return { status: 'failed', error: '请先解除客户端关联的映射、路由或其他配置，再重试。', detail: reason.message }
    case 401:
      return { status: 'failed', error: '登录已失效，请重新登录后重试。' }
    case 403:
      return { status: 'failed', error: '当前账号没有删除此客户端的权限。' }
    default:
      return { status: 'failed', error: reason.message }
  }
}

async function submit() {
  if (deleting.value || signal.aborted || !state.can('clients.delete')) return
  deleting.value = true
  attempted.value = true
  const handledIds: string[] = []
  try {
    // 逐个请求，避免批量删除占满服务器的配置写入队列。
    for (const { id } of pending.value) {
      if (signal.aborted || !state.can('clients.delete')) break
      try {
        const result = await api<{ deleted: boolean }>('/clients/' + encodeURIComponent(id), 'DELETE', undefined, signal)
        if (signal.aborted) return
        if (!result?.deleted) throw new Error('客户端删除结果未确认')
        outcomes.value.set(id, { status: 'deleted' })
        handledIds.push(id)
      } catch (reason) {
        if (signal.aborted) return
        const result = failure(reason)
        outcomes.value.set(id, result)
        if (result.status === 'missing') handledIds.push(id)
        if (!(reason instanceof ApiError) || [401, 403, 429].includes(reason.status) || reason.status >= 500) break
      }
    }
  } finally {
    deleting.value = false
  }
  if (signal.aborted) return
  emit('changed', handledIds)
  if (pending.value.length) return

  if (missing.value) {
    message.info(props.batch
      ? `已删除 ${deleted.value} 个客户端，${missing.value} 个已找不到`
      : '已找不到此客户端')
  } else {
    message.success(props.batch ? `已删除 ${deleted.value} 个客户端` : '客户端已删除')
  }
  emit('deleted')
}
</script>

<template>
  <a-modal :open="true" centered :title="batch ? '批量删除客户端' : '删除客户端'"
    :width="batch ? 720 : 480" :mask-closable="false" :closable="!deleting"
    :keyboard="!deleting" @cancel="emit('close')">
    <div class="delete-dialog-content">
      <p v-if="batch" role="status">
        {{ attempted
          ? `已删除 ${deleted} 个，${missing ? `${missing} 个已找不到，` : ''}${pending.length} 个待完成`
          : `已选 ${clients.length} 个客户端` }}
      </p>
      <p v-else><strong>{{ client.label }}</strong><br />客户端 ID <code class="client-id">{{ client.id }}</code></p>
      <a-alert v-if="associated.length" type="warning" show-icon message="删除客户端前请先解除关联映射">
        <template #description>{{ associated.map(item => item.label || item.path).join('、') }}</template>
      </a-alert>
      <p>删除后，原客户端密钥和证书会失效，在线连接会断开。如需再次使用，请重新添加客户端。</p>
      <template v-if="batch">
        <div class="delete-review-search">
          <a-input-search v-model:value="keyword" aria-label="搜索待删除客户端" placeholder="搜索名称、客户端 ID 或结果" allow-clear />
        </div>
        <business-table :data="rows.visibleRows.value" :row-config="{ keyField: 'id' }" custom-selection stripe
          :first-row="(rows.page.value - 1) * rows.pageSize.value" empty-text="暂无匹配的客户端">
          <vxe-column field="label" title="客户端名称" :min-width="compact ? 82 : 126" class-name="wrap-table-cell">
            <template #default="{ row }">
              <div class="delete-client-label">
                <span>{{ row.label }}</span>
                <code v-if="compact" class="client-id">{{ row.id }}</code>
              </div>
            </template>
          </vxe-column>
          <vxe-column v-if="!compact" field="id" title="客户端 ID" min-width="150" class-name="wrap-table-cell" />
          <vxe-column v-if="attempted" title="删除结果" :min-width="compact ? 94 : 175">
            <template #default="{ row }">
              <div v-if="row.outcome?.status === 'failed'" class="delete-row-error">
                <a-tag color="error">未完成</a-tag>
                <span>{{ row.outcome.error }}</span>
                <span v-if="row.outcome.detail">{{ row.outcome.detail }}</span>
              </div>
              <a-tag v-else-if="row.outcome?.status === 'deleted'" color="success">已删除</a-tag>
              <a-tag v-else>{{ row.outcome?.status === 'missing' ? '已找不到' : '待处理' }}</a-tag>
            </template>
          </vxe-column>
        </business-table>
        <ListPagination :page="rows.page.value" :page-size="rows.pageSize.value" :total="rows.total.value" @change="rows.setPage" />
      </template>
      <a-alert v-else-if="error?.status === 'failed'" :message="error.error" :description="error.detail" type="error" show-icon />
    </div>
    <template #footer>
      <a-button :disabled="deleting" @click="emit('close')">{{ attempted ? '关闭' : '取消' }}</a-button>
      <a-button type="primary" danger :loading="deleting" :disabled="!pending.length"
        @click="submit">{{ attempted && !deleting ? (batch ? '重试未完成项' : '重试删除') : '确认删除' }}</a-button>
    </template>
  </a-modal>
</template>

<style scoped>
.client-id, .delete-row-error { overflow-wrap: anywhere; }
.delete-dialog-content { max-block-size: min(64dvh, 640px); overflow-y: auto; overscroll-behavior: contain; }
.delete-review-search { margin-block-end: 12px; }
.delete-row-error { display: grid; justify-items: start; gap: 4px; padding-block: 6px; }
@media (max-width: 767px) {
  .delete-client-label { display: grid; gap: 4px; padding-block: 6px; overflow-wrap: anywhere; }
  .delete-client-label .client-id { color: var(--console-muted); font-size: 12px; }
  .delete-dialog-content :deep(.ant-tag) { margin-inline-end: 0; white-space: normal; }
}
</style>
