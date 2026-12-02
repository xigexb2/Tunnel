<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, type Client } from '../api'
import ListPagination from '../lists/ListPagination.vue'
import { useConsole } from '../store'
import ClientDetailsDrawer from './ClientDetailsDrawer.vue'

const props = defineProps<{ devices: Client[]; busy: boolean }>()
const emit = defineEmits<{ changed: [] }>()

const state = useConsole()
const selected = ref<Client>()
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

watch([keyword, role, status], () => { page.value = 1 })
const clientRevision = computed(() => JSON.stringify(props.devices.map(({ id, label, role, online }) => [id, label, role, online])))
watch([keyword, role, status, page, pageSize, revision, clientRevision], (_, previous, cleanup) => {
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

watch([() => state.project, () => state.account?.username], () => { selected.value = undefined })
</script>

<template>
  <section class="table-panel" aria-label="客户端列表">
    <div class="client-list-filters">
      <a-input-search v-model:value="keyword" aria-label="搜索客户端" placeholder="搜索名称、客户端 ID" allow-clear :maxlength="128" />
      <a-select v-model:value="role" :options="roleOptions" aria-label="客户端类型" />
      <a-select v-model:value="status" :options="statusOptions" aria-label="客户端连接状态" />
      <a-button :loading="loading" @click="revision++">刷新</a-button>
    </div>
    <a-alert v-if="error" type="error" show-icon :message="error">
      <template #action><a-button size="small" @click="revision++">重试</a-button></template>
    </a-alert>
    <business-table :data="rows" :loading="loading" stripe :row-config="{ keyField: 'id' }" :empty-text="empty" :first-row="((page) - 1) * (pageSize)">
      <vxe-column field="label" title="客户端名称" min-width="150" show-overflow>
        <template #default="{ row }">
          <a-button class="client-name" type="link" :aria-label="`查看客户端 ${row.label}`"
            @click="selected = row">{{ row.label }}</a-button>
        </template>
      </vxe-column>
      <vxe-column title="连接" width="80">
        <template #default="{ row }">
          <a-tag :color="row.online ? 'green' : undefined">{{ row.online ? '在线' : '离线' }}</a-tag>
        </template>
      </vxe-column>
      <vxe-column title="类型" width="92">
        <template #default="{ row }">{{ row.role === 'provider' ? '提供端' : '访问端' }}</template>
      </vxe-column>
      <vxe-column field="id" title="客户端 ID" min-width="220" show-overflow />
      <vxe-column title="操作" width="90" fixed="right">
        <template #default="{ row }"><a-button size="small" @click="selected = row">详情</a-button></template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <ClientDetailsDrawer v-if="current" :key="current.id" :client="current" :busy="busy"
      @changed="reloadClients" @close="selected = undefined" />
  </section>
</template>

<style scoped>
.client-list-filters { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
.client-list-filters :deep(.ant-input-search) { flex: 1 1 180px; max-inline-size: 320px; }
.client-list-filters :deep(.ant-select) { min-inline-size: 100px; }
.client-name { max-inline-size: 100%; overflow: hidden; text-overflow: ellipsis; padding-inline: 0; }
@media (max-width: 767px) {
  .client-list-filters :deep(.ant-input-search) { flex-basis: 100%; max-inline-size: none; }
}
</style>
