<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { CheckboxGroup, Modal, Switch, TabPane as ATabPane, Tabs as ATabs, message } from 'ant-design-vue'
import { api, type Account } from '../api'
import { formatCount, formatDuration } from '../display/quantities'
import { getPorts, type PortEntry, type PortGroup, type PortGroupDraft, type PortResources } from './api'
import { getEndpoints, type EndpointNode } from '../endpoints/api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import PortGroupList from './PortGroupList.vue'
import PortPoolTable from './PortPoolTable.vue'
import ListPagination from '../lists/ListPagination.vue'
import { maxBatchPorts, parsePorts } from './ports-input'
import { useConsole } from '../store'

const props = defineProps<{ accounts: Account[]; nativeEnabled: boolean }>()
const consoleState = useConsole()
const canManage = computed(() => consoleState.can('ports.manage'))
const tab = ref<'ports' | 'groups'>('ports')
const resources = ref<PortResources>()
const busy = ref(false)
const testing = ref(false)
let refreshTimer: ReturnType<typeof setInterval> | undefined
const readyError = ref('')
const formError = ref('')
const groupDialog = ref(false)
const initialGroup = ref('')
const entriesDialog = ref<'add' | 'move' | null>(null)
const groupId = ref('')
const batchDraft = reactive({ ports: '', group: '' })
const filter = ref('')
const activeFilter = ref('')
const filterGroup = ref('')
const filterStatus = ref('')
const occupation = ref('')
const statuses = [
  { value: 'enabled', label: '已启用' }, { value: 'disabled', label: '已停用' }, { value: 'group_disabled', label: '组已停用' },
]
const occupations = [
  { value: 'available', label: '可用' }, { value: 'allocated', label: '已分配' },
  { value: 'used', label: '已使用' }, { value: 'occupied', label: '已占用' },
]
const page = ref(1)
const selected = ref<number[]>([])
const pageSize = ref(10)
const draft = reactive<PortGroupDraft>({ name: '', enabled: true, scope: 'global', assignee: '', endpoint_ids: [] })
const endpointNodes = ref<EndpointNode[]>([])
const scopeOptions = [
  { value: 'global', label: '所有账号' },
  { value: 'account', label: '指定账号' },
  { value: 'provider', label: '指定提供端客户端' },
]
const groupOptions = computed(() => resources.value?.groups.map(row => ({ value: row.id, label: row.name })) ?? [])
const assignees = computed(() => draft.scope === 'account'
  ? props.accounts.map(row => ({ value: row.username, label: row.username }))
  : resources.value?.providers.map(row => ({ value: row.id, label: `${row.label}（${row.owner}）` })) ?? [])
const pageRows = computed(() => resources.value?.entries ?? [])
const selectedSet = computed(() => new Set(selected.value))

function applyPortTest(entry: PortEntry) {
  if (busy.value) return
  if (occupation.value && occupation.value !== entry.usage) {
    return run(() => refresh())
  }
  const current = resources.value
  if (current) current.entries = current.entries.map(row => row.port === entry.port ? entry : row)
}

function explain(reason: unknown) {
  return reason instanceof Error ? reason.message : '操作失败，请重试'
}

async function refresh(
  nextPage = page.value, nextSize = pageSize.value, keyword = activeFilter.value, group = filterGroup.value,
  status = filterStatus.value, occupied = occupation.value,
) {
  const result = await getPorts(nextPage, nextSize, { keyword, group, status, occupation: occupied })
  if (group !== filterGroup.value || keyword !== activeFilter.value
    || status !== filterStatus.value || occupied !== occupation.value) selected.value = []
  resources.value = result
  activeFilter.value = keyword
  filterGroup.value = group
  filterStatus.value = status
  occupation.value = occupied
  page.value = result.page
  pageSize.value = result.page_size
}

async function run(action: () => Promise<void>, dialog = false) {
  if (busy.value) return
  const error = dialog ? formError : readyError
  error.value = ''
  busy.value = true
  try {
    await action()
  } catch (reason) {
    const displayed = dialog && !groupDialog.value && !entriesDialog.value ? readyError : error
    displayed.value = explain(reason)
  } finally {
    busy.value = false
  }
}

onMounted(() => {
  void run(async () => {
    const [resources] = await Promise.all([getEndpoints(), refresh()])
    endpointNodes.value = resources.endpoints.filter(row => row.enabled)
  })
  // 端口探测只刷新当前展示的端口列表，避免干扰端口组操作和正在编辑的表单。
  refreshTimer = setInterval(() => {
    if (tab.value !== 'ports' || entriesDialog.value || groupDialog.value) return
    if (resources.value?.probe_interval_seconds && !testing.value && !document.hidden) void run(() => refresh())
  }, 15_000)
})
onUnmounted(() => clearInterval(refreshTimer))

function searchPorts(input: string) {
  return run(() => refresh(1, pageSize.value, input.trim()))
}

function selectGroup(group: string | undefined) {
  return run(() => refresh(1, pageSize.value, activeFilter.value, group ?? ''))
}

function selectStatus(value: unknown) {
  return run(() => refresh(1, pageSize.value, activeFilter.value, filterGroup.value, String(value ?? '')))
}

function selectOccupation(value: unknown) {
  return run(() => refresh(1, pageSize.value, activeFilter.value, filterGroup.value, filterStatus.value, String(value ?? '')))
}

function changePage(next: number, size: number) {
  return run(() => refresh(size === pageSize.value ? next : 1, size))
}

function openGroup(row?: PortGroup) {
  if (!canManage.value) return
  groupId.value = row?.id ?? ''
  Object.assign(draft, {
    name: row?.name ?? '', enabled: row?.enabled ?? true,
    scope: row?.scope ?? 'global', assignee: row?.assignee ?? '',
    endpoint_ids: row?.endpoint_ids ?? [],
  })
  initialGroup.value = JSON.stringify(groupInput())
  formError.value = ''
  groupDialog.value = true
}

function groupInput() {
  const endpointIds = [...new Set(draft.endpoint_ids.map(id => id.trim()).filter(Boolean))]
  return { ...draft, name: draft.name.trim(), assignee: draft.scope === 'global' ? '' : draft.assignee, endpoint_ids: endpointIds }
}

function saveGroup() {
  if (!canManage.value) return
  return run(async () => {
    const input = groupInput()
    const { name, assignee } = input
    if (!name) throw new Error('请输入端口组名称')
    if (input.endpoint_ids.some(id => !/^[A-Za-z0-9_-]{1,36}$/.test(id))) throw new Error('入口端点编号格式无效')
    if (draft.scope !== 'global' && !assignee) {
      throw new Error(draft.scope === 'account' ? '请选择获得端口使用权限的账号' : '请选择获得端口使用权限的客户端')
    }
    await api('/port-resources/groups' + (groupId.value ? '/' + groupId.value : ''), groupId.value ? 'PUT' : 'POST', input)
    groupDialog.value = false
    message.success('端口组已保存')
    await refresh()
  }, true)
}

function removeGroup(row: PortGroup) {
  if (!canManage.value) return
  Modal.confirm({
    title: `删除「${row.name}」？`,
    content: '请先移走或删除组内端口。仅空端口组可以删除。',
    centered: true, autoFocusButton: 'cancel', maskClosable: false,
    okText: '删除端口组', cancelText: '取消', okType: 'danger',
    onOk: () => run(async () => {
      if (!canManage.value) return
      await api('/port-resources/groups/' + row.id, 'DELETE')
      if (filterGroup.value === row.id) await refresh(1, pageSize.value, activeFilter.value, '')
      else await refresh()
      message.success('端口组已删除')
    }),
  })
}

function selectPort(port: number, checked: boolean) {
  if (checked && selected.value.length === maxBatchPorts) {
    message.warning(`每次最多操作 ${maxBatchPorts} 个端口`)
    return
  }
  selected.value = checked ? [...selected.value, port] : selected.value.filter(value => value !== port)
}

function selectPage(checked: boolean) {
  const visible = new Set(pageRows.value.map(row => row.port))
  const ports = new Set(selected.value)
  for (const port of visible) {
    if (checked) ports.add(port)
    else ports.delete(port)
  }
  if (ports.size > maxBatchPorts) {
    message.warning(`每次最多操作 ${maxBatchPorts} 个端口`)
    return
  }
  selected.value = [...ports]
}

function openBatch(mode: 'add' | 'move') {
  if (!canManage.value) return
  Object.assign(batchDraft, { ports: '', group: '' })
  formError.value = ''
  entriesDialog.value = mode
}

function saveBatch() {
  if (!canManage.value) return
  return run(async () => {
    const adding = entriesDialog.value === 'add'
    const ports = adding ? parsePorts(batchDraft.ports) : selected.value
    if (!ports.length) throw new Error('请先在端口池选择要移动的端口')
    await api('/port-resources/entries', adding ? 'POST' : 'PATCH', { ports, group_id: batchDraft.group })
    entriesDialog.value = null
    selected.value = []
    message.success(adding ? '端口已加入端口池' : '所选端口已移动')
    await refresh()
  }, true)
}

function updateSelected(enabled: boolean) {
  if (!canManage.value) return
  Modal.confirm({
    title: enabled ? '启用所选端口？' : '停用所选端口？',
    content: enabled ? '端口组授权通过后，关联映射将恢复监听。' : '关联映射将停止监听，已有会话将断开。',
    onOk: () => run(async () => {
      await api('/port-resources/entries', 'PATCH', { ports: selected.value, enabled })
      selected.value = []
      await refresh()
      message.success(enabled ? '选中端口已启用' : '选中端口已停用')
    }),
  })
}

function removeSelected() {
  if (!canManage.value || !selected.value.length) return
  const ports = [...selected.value]
  Modal.confirm({
    title: `从端口池删除 ${ports.length} 个端口？`,
    content: '请先删除或移走占用这些端口的映射。',
    centered: true, autoFocusButton: 'cancel', maskClosable: false,
    okText: '删除端口', cancelText: '取消', okType: 'danger',
    onOk: () => run(async () => {
      if (!canManage.value) return
      await api('/port-resources/entries', 'DELETE', { ports })
      selected.value = []
      await refresh()
      message.success('选中端口已删除')
    }),
  })
}

function endpointLabel(id: string) { return endpointNodes.value.find(row => row.id === id)?.name ?? id }

function scopeLabel(row: PortGroup) {
  if (row.scope === 'global') return '所有账号'
  if (row.scope === 'account') return row.assignee
  const provider = resources.value?.providers.find(value => value.id === row.assignee)
  return provider ? `${provider.label}（${provider.owner}）` : row.assignee
}
</script>

<template>
  <section class="table-panel resource-stack" aria-label="端口资源">
    <a-alert v-if="readyError" :message="readyError" type="error" show-icon />
    <a-alert v-if="resources && !nativeEnabled" message="网关尚未启用业务端口监听，当前可先登记端口资源。" type="info" show-icon />
    <a-tabs v-model:active-key="tab" :animated="false" :destroy-inactive-tab-pane="false">
      <a-tab-pane key="ports" tab="端口">
        <div class="resource-toolbar">
          <p v-if="resources?.probe_interval_seconds" class="port-probe-hint">
            每{{ formatDuration(resources.probe_interval_seconds * 1000) }}检测一次，也可以手动测试单个端口。已分配表示业务已登记，已使用表示 Tunnel 正在监听，已占用表示被其他程序占用。
          </p>
          <a-space wrap>
            <a-tag v-if="resources" color="blue">TCP 与 UDP 可使用同一端口号</a-tag>
            <a-button :loading="busy" @click="run(() => refresh())">刷新</a-button>
            <a-button v-if="canManage" type="primary" :disabled="busy || !resources || !groupOptions.length" @click="openBatch('add')">添加端口</a-button>
          </a-space>
        </div>
        <p v-if="resources && !groupOptions.length" class="port-hint">
          暂无端口组。
          <a-button v-if="canManage" type="link" size="small" @click="tab = 'groups'">前往端口组</a-button>
        </p>

        <div class="resource-toolbar resource-filters">
          <div class="port-search">
            <a-input-search v-model:value="filter" aria-label="搜索端口" placeholder="搜索端口号或端口组"
              :maxlength="100" :disabled="busy" allow-clear @search="searchPorts" />
            <a-select :value="filterGroup || undefined" aria-label="筛选端口组" placeholder="全部端口组"
              :options="groupOptions" :disabled="busy" allow-clear @change="selectGroup($event ? String($event) : undefined)" />
            <a-select :value="filterStatus || undefined" aria-label="按状态筛选端口" placeholder="全部状态" :options="statuses"
              :disabled="busy" allow-clear @change="selectStatus" />
            <a-select :value="occupation || undefined" aria-label="按实际状态筛选端口" placeholder="全部实际状态" :options="occupations"
              :disabled="busy" allow-clear @change="selectOccupation" />
          </div>
          <a-space v-if="canManage && selected.length" wrap>
            <span>已选 {{ formatCount(selected.length) }} 个</span>
            <a-button size="small" :disabled="busy" @click="openBatch('move')">移动到组</a-button>
            <a-button size="small" :disabled="busy" @click="updateSelected(true)">启用</a-button>
            <a-button size="small" :disabled="busy" @click="updateSelected(false)">停用</a-button>
            <a-button size="small" danger :disabled="busy" @click="removeSelected">删除</a-button>
            <a-button size="small" type="link" :disabled="busy" @click="selected = []">清除选择</a-button>
          </a-space>
        </div>
        <PortPoolTable :rows="pageRows" :busy="busy" :can-manage="canManage"
          :first-row="(page - 1) * pageSize" :selected="selectedSet"
          @select-port="selectPort" @select-page="selectPage" @tested="applyPortTest" @testing="testing = $event" />
        <ListPagination :page="page" :page-size="pageSize" :total="resources?.total ?? 0" :disabled="busy" @change="changePage" />
      </a-tab-pane>
      <a-tab-pane key="groups" tab="端口组">
        <PortGroupList :rows="resources?.groups ?? []" :busy="busy" :ready="!!resources" :can-manage="canManage"
          :scope-label="scopeLabel" :endpoint-label="endpointLabel" @edit="openGroup" @remove="removeGroup" @refresh="run(() => refresh())" />
      </a-tab-pane>
    </a-tabs>
    <BusinessDrawer :open="canManage && groupDialog" :title="groupId ? '编辑端口组' : '新建端口组'"
      :busy="busy" :dirty="JSON.stringify(groupInput()) !== initialGroup" @close="groupDialog = false">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form layout="vertical" :model="draft" :disabled="busy" @finish="saveGroup">
        <a-form-item label="组名" name="name" required><a-input v-model:value="draft.name" maxlength="40" /></a-form-item>
        <a-form-item label="授权范围" name="scope" required>
          <a-select v-model:value="draft.scope" :options="scopeOptions" @change="draft.assignee = ''" />
        </a-form-item>
        <a-form-item v-if="draft.scope !== 'global'" label="授权目标" name="assignee" required>
          <a-select v-model:value="draft.assignee" :options="assignees" show-search option-filter-prop="label" />
        </a-form-item>
        <a-form-item label="入口节点" name="endpoint_ids"
          extra="不选择时由服务端承载入口。请勾选一个或多个 Endpoint，所选节点会收到同一端口组配置。">
          <CheckboxGroup v-model:value="draft.endpoint_ids" class="endpoint-check-list"
            :options="endpointNodes.map(row => ({ value: row.id, label: row.name }))"
            :disabled="busy" />
          <span v-if="!endpointNodes.length" class="endpoint-check-empty">暂无已启用 Endpoint，当前端口组将由服务端承载入口。</span>
        </a-form-item>
        <a-form-item label="状态" name="enabled">
          <Switch v-model:checked="draft.enabled" aria-label="启用端口组" checked-children="启用" un-checked-children="停用" :disabled="busy" />
        </a-form-item>
      </a-form>
      <template #footer="{ requestClose }">
        <a-button :disabled="busy" @click="requestClose">取消</a-button>
        <a-button type="primary" :loading="busy" @click="saveGroup">保存</a-button>
      </template>
    </BusinessDrawer>
    <BusinessDrawer :open="canManage && entriesDialog !== null"
      :title="entriesDialog === 'add' ? '添加端口' : `移动 ${selected.length} 个端口`"
      :busy="busy" :dirty="Boolean(batchDraft.ports.trim() || batchDraft.group)" @close="entriesDialog = null">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form v-if="entriesDialog" id="port-entries-form" layout="vertical" :model="batchDraft" :disabled="busy" @finish="saveBatch">
        <a-form-item v-if="entriesDialog === 'add'" label="端口或端口范围" name="ports"
          :rules="[{ required: true, whitespace: true, message: '请输入端口或端口范围' }]">
          <a-textarea v-model:value="batchDraft.ports" placeholder="例如 8080, 9000-9010" :rows="3" />
        </a-form-item>
        <a-form-item label="目标端口组" name="group" :rules="[{ required: true, message: '请选择目标端口组' }]">
          <a-select v-model:value="batchDraft.group" :options="groupOptions" show-search option-filter-prop="label" />
        </a-form-item>
      </a-form>
      <template #footer="{ requestClose }">
        <a-button :disabled="busy" @click="requestClose">取消</a-button>
        <a-button type="primary" :loading="busy" html-type="submit" form="port-entries-form">保存</a-button>
      </template>
    </BusinessDrawer>
  </section>
</template>

<style scoped>
.port-probe-hint { margin: 4px 0 0; color: var(--console-muted); }
.resource-stack { display: grid; grid-template-columns: minmax(0, 1fr); gap: 16px; }
.port-hint { color: var(--console-muted); }
.resource-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; }
.port-search { display: flex; flex-wrap: wrap; gap: 8px; min-inline-size: 0; }
.port-search > * { flex: 1 1 160px; min-inline-size: 0; }
.endpoint-check-list { display: flex; flex-wrap: wrap; gap: 8px 16px; padding: 8px 0 2px; }
.endpoint-check-list :deep(.ant-checkbox-wrapper) { margin-inline-start: 0; }
.endpoint-check-empty { display: block; color: var(--console-muted); font-size: 12px; line-height: 1.5; }
@media (max-width: 767px) {
  .port-search { inline-size: 100%; }
}
</style>
