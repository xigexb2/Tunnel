<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, type Client } from '../api'
import { useCompactContent } from '../layout/useCompactContent'
import ListPagination from '../lists/ListPagination.vue'
import { useConsole } from '../store'
import ClientDeleteDialog from './ClientDeleteDialog.vue'
import ClientDetailsDrawer from './ClientDetailsDrawer.vue'

const props = defineProps<{ devices: Client[]; busy: boolean }>()
const emit = defineEmits<{ changed: [] }>()

const state = useConsole()
const compact = useCompactContent()
const selected = ref<Client>()
const canDelete = computed(() => state.can('clients.delete'))
const deletion = ref<{ clients: Client[]; batch: boolean }>()
const checkedIds = ref(new Set<string>())
type TableSelection = { getCheckboxRecords(): Client[]; clearCheckboxRow(): Promise<unknown> }
let tableSelection: TableSelection | undefined
const keyword = ref('')
const role = ref('')
const status = ref('')
const page = ref(1)
const pageSize = ref(10)
const rows = ref<Client[]>([])
const total = ref(0)
const loading = ref(false)
const error = ref('')
const revision = ref(0)
const checkedClients = computed(() => rows.value.filter(row => checkedIds.value.has(row.id)))
const current = computed(() => {
  const client = selected.value
  return client && (props.devices.find(row => row.id === client.id) ?? rows.value.find(row => row.id === client.id) ?? client)
})
const roleOptions = [
  { label: '全部类型', value: '' }, { label: '提供端', value: 'provider' }, { label: '访问端', value: 'visitor' },
]
const statusOptions = [
  { label: '全部状态', value: '' }, { label: '在线', value: 'online' }, { label: '离线', value: 'offline' },
]
const empty = computed(() => keyword.value || role.value || status.value ? '暂无匹配的客户端' : '注册第一个客户端后即可创建映射')

function setPage(current: number, size: number) {
  page.value = pageSize.value === size ? current : 1
  pageSize.value = size
}

function checked({ $table }: { $table: TableSelection }) {
  tableSelection = $table
  checkedIds.value = new Set($table.getCheckboxRecords().map(row => row.id))
}

function clearChecked() {
  checkedIds.value.clear()
  void tableSelection?.clearCheckboxRow()
}

watch([keyword, role, status, page, pageSize], clearChecked)
watch([keyword, role, status], () => { page.value = 1 })
const clientRevision = computed(() => JSON.stringify(props.devices.map(({ id, label, role, online }) => [id, label, role, online])))
watch([keyword, role, status, page, pageSize, revision, clientRevision, () => state.project, () => state.account?.username], (_, previous, cleanup) => {
  const request = new AbortController()
  const filtersChanged = previous?.[0] !== keyword.value
  loading.value = true
  const timer = window.setTimeout(async () => {
    try {
      const query = new URLSearchParams({ page: String(page.value), page_size: String(pageSize.value) })
      if (keyword.value.trim()) query.set('keyword', keyword.value.trim())
      if (role.value) query.set('role', role.value)
      if (status.value) query.set('status', status.value)
      const result = await api<{ items: Client[]; total: number }>('/clients?' + query, 'GET', undefined, request.signal)
      if (request.signal.aborted) return
      total.value = result.total
      const lastPage = Math.max(1, Math.ceil(result.total / pageSize.value))
      if (page.value > lastPage) {
        page.value = lastPage
      } else {
        rows.value = result.items
        checkedIds.value = new Set(checkedClients.value.map(row => row.id))
        error.value = ''
      }
    } catch (reason) {
      if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '客户端列表读取失败'
    } finally {
      if (!request.signal.aborted) loading.value = false
    }
  }, filtersChanged ? 220 : 0)
  cleanup(() => {
    clearTimeout(timer)
    request.abort()
  })
}, { immediate: true })

function reloadClients() {
  revision.value++
  emit('changed')
}

function openDeletion(clients: Client[], batch = false) {
  if (!canDelete.value || props.busy || loading.value || !clients.length) return
  deletion.value = { clients, batch }
}

function deletionChanged(handledIds: string[]) {
  for (const id of handledIds) checkedIds.value.delete(id)
  reloadClients()
}

watch([() => state.project, () => state.account?.username], () => {
  clearChecked()
  selected.value = undefined
  deletion.value = undefined
  rows.value = []
  total.value = 0
  error.value = ''
  page.value = 1
})
watch(canDelete, allowed => { if (!allowed) deletion.value = undefined })
</script>

<template>
  <section class="table-panel" aria-label="客户端列表">
    <div class="client-list-filters">
      <a-input-search v-model:value="keyword" aria-label="搜索客户端" placeholder="搜索名称、客户端 ID" allow-clear :maxlength="128" />
      <a-select v-model:value="role" :options="roleOptions" aria-label="客户端类型" />
      <a-select v-model:value="status" :options="statusOptions" aria-label="客户端连接状态" />
      <a-button :loading="loading" @click="revision++">刷新</a-button>
      <div v-if="$slots.actions" class="client-list-actions"><slot name="actions" /></div>
    </div>
    <div v-if="canDelete && checkedClients.length" class="client-list-selection">
      <span aria-live="polite">已选 {{ checkedClients.length }} 个客户端</span>
      <a-button danger :disabled="busy || loading" @click="openDeletion(checkedClients, true)">批量删除</a-button>
      <a-button type="text" @click="clearChecked">取消选择</a-button>
    </div>
    <a-alert v-if="error" type="error" show-icon :message="error">
      <template #action><a-button size="small" @click="revision++">重试</a-button></template>
    </a-alert>
    <business-table :data="rows" :loading="loading" stripe :row-config="{ keyField: 'id' }"
      :empty-text="empty" :first-row="(page - 1) * pageSize" @checkbox-change="checked" @checkbox-all="checked">
      <vxe-column field="label" title="客户端名称" :min-width="compact ? 100 : 150" :show-overflow="!compact">
        <template #default="{ row }">
          <div class="client-cell">
            <a-button class="client-name" type="link" :aria-label="`查看客户端 ${row.label}`"
              @click="selected = row">{{ row.label }}</a-button>
            <span v-if="compact" class="client-cell-status">
              <a-tag :color="row.online ? 'success' : undefined">{{ row.online ? '在线' : '离线' }}</a-tag>
              {{ row.role === 'provider' ? '提供端' : '访问端' }}
            </span>
          </div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="连接" width="80">
        <template #default="{ row }">
          <a-tag :color="row.online ? 'success' : undefined">{{ row.online ? '在线' : '离线' }}</a-tag>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="类型" width="92">
        <template #default="{ row }">{{ row.role === 'provider' ? '提供端' : '访问端' }}</template>
      </vxe-column>
      <vxe-column v-if="!compact" field="id" title="客户端 ID" min-width="220" show-overflow />
      <vxe-column title="操作" :width="canDelete ? 116 : 70" fixed="right" align="center">
        <template #default="{ row }">
          <div class="client-row-actions">
            <a-button size="small" type="text" @click="selected = row">详情</a-button>
            <a-button v-if="canDelete" size="small" type="text" danger :disabled="busy || loading"
              :aria-label="`删除客户端 ${row.label}`" @click="openDeletion([row])">删除</a-button>
          </div>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <ClientDetailsDrawer v-if="current" :key="current.id" :client="current" :busy="busy"
      @changed="reloadClients" @close="selected = undefined" />
    <ClientDeleteDialog v-if="canDelete && deletion" :clients="deletion.clients" :batch="deletion.batch"
      @changed="deletionChanged" @deleted="deletion = undefined" @close="deletion = undefined" />
  </section>
</template>

<style scoped>
.client-list-filters { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
.client-list-filters :deep(.ant-input-search) { flex: 1 1 180px; max-inline-size: 320px; }
.client-list-filters :deep(.ant-select) { min-inline-size: 100px; }
.client-list-actions { margin-inline-start: auto; }
.client-list-selection {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  padding: 8px 12px;
  margin-bottom: 12px;
  background: var(--console-surface-muted);
  border-radius: 8px;
}
.client-name { max-inline-size: 100%; overflow: hidden; text-overflow: ellipsis; padding-inline: 0; }
.client-cell { min-inline-size: 0; }
.client-cell-status { display: block; color: var(--console-muted); font-size: 12px; line-height: 1.35; }
.client-cell-status :deep(.ant-tag) { margin-inline-end: 4px; padding-inline: 5px; line-height: 17px; }
.client-row-actions { display: flex; align-items: center; justify-content: center; gap: 4px; }
.client-row-actions :deep(.ant-btn) { padding-inline: 6px; }
@media (max-width: 767px) {
  .client-list-filters :deep(.ant-input-search) { flex-basis: 100%; max-inline-size: none; }
  .client-cell { padding-block: 6px; }
  .client-name { display: block; block-size: auto; margin-block-end: 2px; text-align: start; }
  .client-row-actions :deep(.ant-btn) { min-inline-size: 44px; min-block-size: 36px; }
}
</style>
