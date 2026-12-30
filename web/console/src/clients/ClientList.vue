<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { Dropdown, Menu, MenuItem, message } from 'ant-design-vue'
import { api, ApiError, type Client } from '../api'
import { formatCount } from '../display/quantities'
import { useCompactContent } from '../layout/useCompactContent'
import ListPagination from '../lists/ListPagination.vue'
import { useConsole } from '../store'
import ClientDeleteDialog from './ClientDeleteDialog.vue'
import ClientDetailsDrawer from './ClientDetailsDrawer.vue'
import ClientNameEditor from './ClientNameEditor.vue'
import ClientResources from './ClientResources.vue'
import { clientStatus, clientTypeLabel, clientTypeOptions, type ClientType } from './client-types'

const props = defineProps<{ devices: Client[]; busy: boolean }>()
const emit = defineEmits<{ changed: [] }>()

const state = useConsole()
const compact = useCompactContent()
const selected = ref<Client>()
const canEdit = computed(() => state.can('clients.configure'))
const canDelete = computed(() => state.can('clients.delete'))
const editing = ref<Client>()
const actionWidth = computed(() => compact.value ? 80 : 70 + 46 * (Number(canEdit.value) + Number(canDelete.value)))
const deletion = ref<{ clients: Client[]; batch: boolean }>()
const checkedIds = ref(new Set<string>())
type TableSelection = { getCheckboxRecords(): Client[]; clearCheckboxRow(): Promise<unknown> }
let tableSelection: TableSelection | undefined
const keyword = ref('')
const status = ref('')
const clientType = ref<ClientType | ''>('')
const types = [{ label: '全部类型', value: '' }, ...clientTypeOptions(['native', 'frp', 'neutrino'])]
const page = ref(1)
const pageSize = ref(10)
const rows = ref<Client[]>([])
const total = ref(0)
const loading = ref(false)
const error = ref('')
const revision = ref(0)
const checkedClients = computed(() => rows.value.filter(row => checkedIds.value.has(row.id)))
const liveClients = computed(() => new Map(props.devices.map(client => [client.id, client])))
const current = computed(() => {
  const client = selected.value
  return client && (liveClients.value.get(client.id) ?? rows.value.find(row => row.id === client.id) ?? client)
})
type Sample = NonNullable<Client['resources']>
const sampleValidityMs = 45_000
const samples = shallowRef(new Map<string, Sample>())
const pageIsLatest = ref(false)

function latestSample(client?: Client, other?: Client) {
  if (client?.client_type !== 'native' || !client.online || !client.protocol_enabled || !client.resources) return
  // 分页与实时快照可能交错到达，仅同一连接的两个有效样本可按服务端时间比较。
  if (other?.online && other.last_connected_at === client.last_connected_at && other.resources
    && other.resources.received_at_ms > client.resources.received_at_ms) return other.resources
  return client.resources
}

// 仅更新可见行和详情的读数，不重新加载分页或重置表格勾选。最新快照缺少样本时立即清空旧值。
watch([liveClients, rows, current, pageIsLatest], ([live, pageRows, opened, preferPage], _, cleanup) => {
  const visible = new Map(pageRows.map(row => [row.id, row]))
  if (opened && !visible.has(opened.id)) visible.set(opened.id, opened)
  let timer: number | undefined
  function update() {
    const next = new Map<string, Sample>()
    const now = Date.now()
    let expires = Infinity
    for (const [id, row] of visible) {
      const snapshot = live.get(id)
      const sample = preferPage ? latestSample(row, snapshot) : latestSample(snapshot, row)
      if (!sample || !Number.isFinite(sample.received_at_ms) || now - sample.received_at_ms > sampleValidityMs) continue
      next.set(id, sample)
      expires = Math.min(expires, sample.received_at_ms + sampleValidityMs + 1)
    }
    samples.value = next
    // 共享最近一次到期的定时器，快照中断时也能自动隐藏过期数据。
    if (next.size) timer = window.setTimeout(update, Math.min(sampleValidityMs + 1, expires - now))
  }
  update()
  cleanup(() => window.clearTimeout(timer))
})
const statusOptions = [
  { label: '全部状态', value: '' }, { label: '在线', value: 'online' }, { label: '离线', value: 'offline' },
]
const empty = computed(() => keyword.value || status.value || clientType.value ? '暂无匹配的客户端' : '添加客户端后即可创建映射')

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

watch([keyword, status, clientType, page, pageSize], clearChecked)
watch([keyword, status, clientType], () => { page.value = 1 })
// 全量快照中的客户端可能已在另一窗口删除，及时关闭旧实例的详情和编辑表单。
watch(() => props.devices, devices => {
  pageIsLatest.value = false
  if (selected.value && !devices.some(row => row.id === selected.value?.id)) selected.value = undefined
  if (editing.value && !devices.some(row => row.id === editing.value?.id)) editing.value = undefined
})
const clientRevision = computed(() => JSON.stringify(props.devices.map(device =>
  [device.id, device.label, device.note, device.online, device.protocol_enabled, device.client_type, device.has_legacy_neutrino])))
watch([keyword, status, clientType, page, pageSize, revision, clientRevision, () => state.account?.username], (_, previous, cleanup) => {
  const request = new AbortController()
  const filtersChanged = previous?.[0] !== keyword.value
  loading.value = true
  const timer = window.setTimeout(async () => {
    try {
      const query = new URLSearchParams({ page: String(page.value), page_size: String(pageSize.value) })
      if (keyword.value.trim()) query.set('keyword', keyword.value.trim())
      if (status.value) query.set('status', status.value)
      if (clientType.value) query.set('client_type', clientType.value)
      const devicesAtRequest = props.devices
      const result = await api<{ items: Client[]; total: number }>('/clients?' + query, 'GET', undefined, request.signal)
      if (request.signal.aborted) return
      total.value = result.total
      const lastPage = Math.max(1, Math.ceil(result.total / pageSize.value))
      if (page.value > lastPage) {
        page.value = lastPage
      } else {
        rows.value = result.items
        pageIsLatest.value = devicesAtRequest === props.devices
        checkedIds.value = new Set(checkedClients.value.map(row => row.id))
        error.value = ''
      }
    } catch (reason) {
      if (!request.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '加载客户端列表失败'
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

/** 只更新本次修改的资料，再重新读取服务器分页和客户端选项。 */
function renamed(patch: Partial<Pick<Client, 'label' | 'note'>>) {
  const id = editing.value?.id
  if (!id) return
  rows.value = rows.value.map(row => row.id === id ? { ...row, ...patch } : row)
  state.devices = state.devices.map(device => device.id === id ? { ...device, ...patch } : device)
  if (selected.value?.id === id) selected.value = { ...selected.value, ...patch }
  editing.value = undefined
  message.success('客户端资料已更新')
  reloadClients()
}

function openDeletion(clients: Client[], batch = false) {
  if (!canDelete.value || props.busy || loading.value || !clients.length) return
  deletion.value = { clients, batch }
}

function deletionChanged(handledIds: string[]) {
  for (const id of handledIds) checkedIds.value.delete(id)
  reloadClients()
}

watch(() => state.account?.username, () => {
  clearChecked()
  selected.value = undefined
  editing.value = undefined
  deletion.value = undefined
  rows.value = []
  total.value = 0
  error.value = ''
  page.value = 1
})
watch(canDelete, allowed => { if (!allowed) deletion.value = undefined })
watch(canEdit, allowed => { if (!allowed) editing.value = undefined })
</script>

<template>
  <section class="table-panel" aria-label="客户端列表">
    <div class="client-list-filters">
      <a-input-search v-model:value="keyword" aria-label="搜索客户端" placeholder="搜索名称、客户端 ID" allow-clear :maxlength="128" />
      <a-select v-model:value="status" :options="statusOptions" aria-label="客户端连接状态" />
      <a-select v-model:value="clientType" :options="types" aria-label="筛选客户端类型" />
      <a-button :loading="loading" @click="reloadClients">刷新</a-button>
      <div v-if="$slots.actions" class="client-list-actions"><slot name="actions" /></div>
    </div>
    <div v-if="canDelete && checkedClients.length" class="client-list-selection">
      <span aria-live="polite">已选 {{ formatCount(checkedClients.length) }} 个客户端</span>
      <a-button danger :disabled="busy || loading" @click="openDeletion(checkedClients, true)">批量删除</a-button>
      <a-button type="text" @click="clearChecked">取消选择</a-button>
    </div>
    <a-alert v-if="error" type="error" show-icon :message="error">
      <template #action><a-button size="small" @click="revision++">重试</a-button></template>
    </a-alert>
    <business-table :data="rows" :loading="loading" stripe :row-config="{ keyField: 'id' }"
      :empty-text="empty" :first-row="(page - 1) * pageSize" @checkbox-change="checked" @checkbox-all="checked">
      <vxe-column field="label" title="客户端名称" :min-width="compact ? 100 : 150" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div class="client-cell">
            <a-button class="client-name" type="link" :aria-label="`查看客户端 ${row.label}`"
              @click="selected = row">{{ row.label }}</a-button>
            <div v-if="row.note" class="client-note">{{ row.note }}</div>
            <span v-if="compact" class="client-cell-status">
              {{ clientTypeLabel(row.client_type) }}
              <a-tag :color="clientStatus(row).color">{{ clientStatus(row).label }}</a-tag>
            </span>
            <ClientResources v-if="compact" :sample="samples.get(row.id)" />
          </div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" field="client_type" title="类型" width="145">
        <template #default="{ row }">{{ clientTypeLabel(row.client_type) }}</template>
      </vxe-column>
      <vxe-column v-if="!compact" title="状态" width="105">
        <template #default="{ row }">
          <a-tag :color="clientStatus(row).color">{{ clientStatus(row).label }}</a-tag>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="资源使用率" min-width="255" class-name="wrap-table-cell">
        <template #default="{ row }"><ClientResources :sample="samples.get(row.id)" /></template>
      </vxe-column>
      <vxe-column title="操作" :width="actionWidth" fixed="right" align="center">
        <template #default="{ row }">
          <Dropdown v-if="compact && (canEdit || canDelete)" :trigger="['click']" placement="bottomRight" autofocus>
            <a-button size="small" type="text" class="client-compact-action"
              :aria-label="'客户端操作 ' + row.label" aria-haspopup="menu">操作</a-button>
            <template #overlay>
              <Menu>
                <MenuItem key="details" @click="selected = row">详情</MenuItem>
                <MenuItem v-if="canEdit" key="edit" :disabled="busy || loading" @click="editing = row">编辑</MenuItem>
                <MenuItem v-if="canDelete" key="delete" danger :disabled="busy || loading"
                  @click="openDeletion([row])">删除</MenuItem>
              </Menu>
            </template>
          </Dropdown>
          <div v-else class="client-row-actions">
            <a-button size="small" type="text" @click="selected = row">详情</a-button>
            <a-button v-if="canEdit" size="small" type="text" :disabled="busy || loading"
              :aria-label="`编辑客户端 ${row.label}`" @click="editing = row">编辑</a-button>
            <a-button v-if="canDelete" size="small" type="text" danger :disabled="busy || loading"
              :aria-label="`删除客户端 ${row.label}`" @click="openDeletion([row])">删除</a-button>
          </div>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <ClientDetailsDrawer v-if="current" :key="current.id" :client="current" :sample="samples.get(current.id)" :busy="busy"
      @changed="reloadClients" @close="selected = undefined" />
    <ClientNameEditor v-if="canEdit && editing" :client="editing" @saved="renamed" @close="editing = undefined" />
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
.client-name {
  max-inline-size: 100%;
  block-size: auto;
  padding-inline: 0;
  text-align: start;
  white-space: normal;
  overflow-wrap: anywhere;
}
.client-cell { min-inline-size: 0; }
.client-note { color: var(--console-muted); font-size: 12px; overflow-wrap: anywhere; }
.client-cell-status { display: block; color: var(--console-muted); font-size: 12px; line-height: 1.35; }
.client-cell-status :deep(.ant-tag) { margin-inline-end: 4px; padding-inline: 5px; line-height: 17px; }
.client-row-actions { display: flex; align-items: center; justify-content: center; gap: 4px; }
.client-row-actions :deep(.ant-btn) { padding-inline: 6px; }
@media (max-width: 767px) {
  .client-list-filters :deep(.ant-input-search) { flex-basis: 100%; max-inline-size: none; }
  .client-cell { padding-block: 6px; }
  .client-name { display: block; margin-block-end: 2px; }
  .client-compact-action, .client-row-actions :deep(.ant-btn) { min-inline-size: 44px; min-block-size: 36px; }
}
</style>
