<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, type Client } from '../api'
import ListPagination from '../lists/ListPagination.vue'
import { useCompactContent } from '../layout/useCompactContent'
import { useConsole } from '../store'
import ClientDeleteDialog from './ClientDeleteDialog.vue'
import ClientKeyDialog from './ClientKeyDialog.vue'

const props = defineProps<{ devices: Client[]; busy: boolean }>()
const emit = defineEmits<{
  runtime: [device: Client]
  bandwidth: [device: Client]
  rotation: [device: Client]
  access: [device: Client]
  extensions: [device: Client]
  logs: [device: Client]
  changed: []
}>()

const state = useConsole()
const compact = useCompactContent()
const canDelete = computed(() => state.can('clients.delete'))
const canViewKey = computed(() => state.can('clients.key'))
const canRotate = computed(() => state.can('page.rotation'))
const canReadLogs = computed(() => state.can('clients.logs'))
const selected = ref<Client>()
const keyDevice = ref<Client>()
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

// 项目、账号或权限变化后，确认窗口必须重新选择客户端
watch([() => state.project, () => state.account?.username, canDelete], () => { selected.value = undefined })
watch([() => state.project, () => state.account?.username, canViewKey], () => { keyDevice.value = undefined })
</script>

<template>
  <section class="table-panel" aria-label="客户端列表">
    <div class="client-list-filters">
      <a-input-search v-model:value="keyword" aria-label="搜索客户端" placeholder="搜索名称、客户端 ID" allow-clear :maxlength="128" />
      <a-select v-model:value="role" :options="roleOptions" aria-label="客户端类型" />
      <a-select v-model:value="status" :options="statusOptions" aria-label="客户端连接状态" />
    </div>
    <a-alert v-if="error" type="error" show-icon :message="error">
      <template #action><a-button size="small" @click="revision++">重试</a-button></template>
    </a-alert>
    <template v-if="compact">
      <ul v-if="rows.length" class="compact-list">
        <li v-for="row in rows" :key="row.id" class="compact-card">
          <div class="compact-card__header">
            <h2 class="compact-card__title">{{ row.label }}</h2>
            <a-button class="device-state" type="text" size="small" :aria-label="`查看 ${row.label} 运行状态`" @click="emit('runtime', row)">
              <a-tag :color="row.online ? 'green' : undefined">{{ row.online ? '在线' : '离线' }}</a-tag>
            </a-button>
          </div>
          <p class="compact-card__description">{{ row.role === 'provider' ? '提供端' : '访问端' }} · <code>{{ row.id }}</code></p>
          <div class="compact-card__actions">
            <a-button size="small" @click="emit('access', row)">接入管理</a-button>
            <a-button v-if="canViewKey" type="text" size="small" :aria-label="`查看客户端 key · ${row.label}`"
              @click="keyDevice = row">查看客户端 key</a-button>
            <a-button v-if="row.role === 'provider'" type="text" size="small" @click="emit('bandwidth', row)">默认限速</a-button>
            <a-button v-if="canRotate" type="text" size="small" @click="emit('rotation', row)">查看证书</a-button>
            <a-button type="text" size="small" @click="emit('extensions', row)">插件与虚拟网络</a-button>
            <a-button v-if="canReadLogs" type="text" size="small" @click="emit('logs', row)">客户端日志</a-button>
            <a-button v-if="canDelete" type="text" size="small" danger :disabled="busy"
              :aria-label="`删除客户端 ${row.label}`" @click="selected = row">删除客户端</a-button>
          </div>
        </li>
      </ul>
      <p v-else class="compact-empty" role="status">{{ loading ? "正在加载…" : empty }}</p>
    </template>
    <vxe-table v-else :data="rows" :loading="loading" stripe :row-config="{ keyField: 'id' }" :empty-text="empty">
      <vxe-column field="label" title="客户端名称" min-width="140" />
      <vxe-column field="id" title="客户端 ID" min-width="220" show-overflow />
      <vxe-column title="角色" width="100">
        <template #default="{ row }">{{ row.role === 'provider' ? '提供端' : '访问端' }}</template>
      </vxe-column>
      <vxe-column title="连接" width="94">
        <template #default="{ row }">
          <a-button class="device-state" type="text" size="small" :aria-label="`查看 ${row.label} 运行状态`" @click="emit('runtime', row)">
            <a-tag :color="row.online ? 'green' : undefined">{{ row.online ? '在线' : '离线' }}</a-tag>
          </a-button>
        </template>
      </vxe-column>
      <vxe-column title="流量限速" width="120">
        <template #default="{ row }">
          <a-button v-if="row.role === 'provider'" type="text" size="small" @click="emit('bandwidth', row)">默认限速</a-button>
          <span v-else>—</span>
        </template>
      </vxe-column>
      <vxe-column v-if="canRotate" title="证书" width="140">
        <template #default="{ row }"><a-button type="text" size="small" @click="emit('rotation', row)">查看证书</a-button></template>
      </vxe-column>
      <vxe-column title="接入" width="115">
        <template #default="{ row }"><a-button size="small" @click="emit('access', row)">接入管理</a-button></template>
      </vxe-column>
      <vxe-column v-if="canViewKey" title="客户端 key" width="130">
        <template #default="{ row }">
          <a-button type="text" size="small" :aria-label="`查看客户端 key · ${row.label}`"
            @click="keyDevice = row">查看客户端 key</a-button>
        </template>
      </vxe-column>
      <vxe-column title="扩展" width="140">
        <template #default="{ row }"><a-button type="text" size="small" @click="emit('extensions', row)">插件与虚拟网络</a-button></template>
      </vxe-column>
      <vxe-column v-if="canReadLogs" title="日志" width="96">
        <template #default="{ row }"><a-button type="text" size="small" @click="emit('logs', row)">客户端日志</a-button></template>
      </vxe-column>
      <vxe-column v-if="canDelete" title="操作" width="112" fixed="right">
        <template #default="{ row }">
          <a-button type="text" size="small" danger :disabled="busy"
            :aria-label="`删除客户端 ${row.label}`" @click="selected = row">删除客户端</a-button>
        </template>
      </vxe-column>
    </vxe-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <ClientDeleteDialog v-if="selected && canDelete" :key="selected.id" :device="selected"
      @changed="reloadClients" @close="selected = undefined" />
    <ClientKeyDialog v-if="keyDevice && canViewKey" :key="keyDevice.id" :client="keyDevice"
      @close="keyDevice = undefined" />
  </section>
</template>

<style scoped>
.client-list-filters { display: grid; grid-template-columns: minmax(140px, 320px) repeat(2, minmax(100px, 130px)); gap: 8px; margin-bottom: 12px; }
.device-state { padding-inline: 6px; }
.device-state .ant-tag { margin-inline: 0; }
@media (max-width: 767px) {
  .client-list-filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .client-list-filters :deep(.ant-input-search) { grid-column: 1 / -1; }
  .device-state { min-block-size: 36px; }
}
</style>
