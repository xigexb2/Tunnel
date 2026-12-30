<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Checkbox } from 'ant-design-vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { mappingStatus, mappingStatuses } from './mapping-list/mapping-status'
import type { Client, Mapping } from '../api'
import { clientTypeLabel, clientTypeOptions, type ClientType } from '../clients/client-types'
import { useConsole } from '../store'
import MappingApplyStatus from './MappingApplyStatus.vue'
import MappingBatchDialog from './MappingBatchDialog.vue'
import MappingDeleteDialog from './MappingDeleteDialog.vue'
import MappingBulkDeleteDialog from './MappingBulkDeleteDialog.vue'
import MappingRowActions from './mapping-list/MappingRowActions.vue'
import MappingRowStatus from './mapping-list/MappingRowStatus.vue'
import { SERVER_PROVIDER, SERVER_PROVIDER_LABEL } from './server-provider'
import { mappingRelayText } from './mapping-fields'
import { mappingProtocol } from './mapping-editor/mapping-target'
import { businessProtocolSearch, businessProtocolText } from './mapping-editor/native-admission'
import { mappingBatchLimit } from './mapping-lifecycle-api'
import { useCompactContent } from '../layout/useCompactContent'

const props = defineProps<{
  mappings: Mapping[]
  devices: Client[]
  busy: boolean
  observedAt?: number | null
  publicPort: (port: number) => string
  deviceLabel: (id: string) => string
}>()
const emit = defineEmits<{
  detail: [mapping: Mapping]
  health: [mapping: Mapping]
  edit: [mapping: Mapping]
  toggle: [mapping: Mapping]
  refresh: []
  updated: []
}>()
const consoleState = useConsole()
const compact = useCompactContent()
const canBatch = computed(() => consoleState.can('mappings.batch'))
const canDelete = computed(() => consoleState.can('mappings.delete'))
const canSelect = computed(() => canBatch.value || canDelete.value)
const keyword = ref('')
const kind = ref<Mapping['kind']>()
const status = ref<keyof typeof mappingStatuses>()
type ProviderType = 'server' | ClientType
const providerTypeFilter = ref<ProviderType>()
const providerFilter = ref<string>()
const kinds = ['tcp', 'udp', 'stcp', 'sudp', 'xtcp'].map(value => ({ value, label: value.toUpperCase() }))
const statuses = Object.entries(mappingStatuses).map(([value, { label }]) => ({ value, label }))
const providerTypes = [
  { value: 'server' as const, label: SERVER_PROVIDER_LABEL },
  ...clientTypeOptions(['native', 'frp', 'neutrino']),
]
const providerOptions = computed(() => [
  { value: SERVER_PROVIDER, label: SERVER_PROVIDER_LABEL },
  ...props.devices.map(device => ({ value: device.id, label: props.deviceLabel(device.id) })),
])
function mappingProviderType(row: Mapping): ProviderType | undefined {
  if (row.provider === SERVER_PROVIDER) return 'server'
  return props.devices.find(device => device.id === row.provider)?.client_type
}
function providerTypeLabel(type: ProviderType | undefined) {
  return type === 'server' ? SERVER_PROVIDER_LABEL : type ? clientTypeLabel(type) : ''
}
const matching = computed(() => props.mappings.filter(row =>
  (!kind.value || row.kind === kind.value)
  && (!status.value || mappingStatus(row, props.observedAt) === status.value)
  && (!providerTypeFilter.value || mappingProviderType(row) === providerTypeFilter.value)
  && (!providerFilter.value || row.provider === providerFilter.value)
  && matchesKeyword(keyword.value, row.label, row.path, row.target, row.kind, mappingProtocol(row), row.port?.toString(), row.port == null ? '访问者穿透' : '原生穿透', row.port == null ? undefined : props.publicPort(row.port),
    mappingStatuses[mappingStatus(row, props.observedAt)].label, keyword.value && businessProtocolSearch(row),
    props.deviceLabel(row.provider), providerTypeLabel(mappingProviderType(row)), row.provider === SERVER_PROVIDER ? undefined : mappingRelayText(row))))
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => matching.value,
  () => [keyword.value, kind.value, status.value, providerTypeFilter.value, providerFilter.value, consoleState.account?.username])
const selected = ref(new Set<string>())
const batch = ref<{ rows: Mapping[]; enabled: boolean }>()
const deletingPath = ref<string>()
const deletingRows = ref<Mapping[]>()
const selectedRows = computed(() => matching.value.filter(row => selected.value.has(row.path)))
const pageSelection = computed(() => visibleRows.value.filter(row => selected.value.has(row.path)).length)
const allSelected = computed(() => visibleRows.value.length > 0 && pageSelection.value === visibleRows.value.length)
const canSelectAll = computed(() => visibleRows.value.length > 0
  && selected.value.size + visibleRows.value.length - pageSelection.value <= mappingBatchLimit)

watch([keyword, kind, status, providerTypeFilter, providerFilter, () => consoleState.account?.username], () => selected.value.clear())

watch(() => props.mappings, rows => {
  const visible = new Set(rows.map(row => row.path))
  for (const path of selected.value) {
    if (!visible.has(path)) selected.value.delete(path)
  }
})

function select(path: string, checked: boolean) {
  if (!checked) selected.value.delete(path)
  else if (selected.value.size < mappingBatchLimit) selected.value.add(path)
}

function selectAll(checked: boolean) {
  if (checked && !canSelectAll.value) return
  for (const row of visibleRows.value) select(row.path, checked)
}

function batchChanged(paths: string[]) {
  for (const path of paths) selected.value.delete(path)
  emit('updated')
}

function activating(row: Mapping) {
  return row.config_state === 'pending' || row.config_state === 'committed'
}
</script>

<template>
  <section class="table-panel">
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="筛选映射" placeholder="搜索名称、路径、协议、提供端或目标" allow-clear />
      <a-select v-model:value="kind" aria-label="按协议筛选映射" placeholder="全部协议" :options="kinds" allow-clear />
      <a-select v-model:value="status" aria-label="按状态筛选映射" placeholder="全部状态" :options="statuses" allow-clear />
      <a-select v-model:value="providerTypeFilter" aria-label="按提供端类型筛选映射" placeholder="全部提供端类型" :options="providerTypes" allow-clear />
      <a-select v-model:value="providerFilter" aria-label="按提供端筛选映射" placeholder="全部提供端" :options="providerOptions" show-search option-filter-prop="label" allow-clear
        :dropdown-match-select-width="false" dropdown-class-name="mapping-provider-filter-dropdown" />
      <a-button :loading="busy" @click="emit('refresh')">刷新</a-button>
      <slot name="tools" :matching="matching" />
    </div>
    <div v-if="canSelect && selectedRows.length" class="mapping-selection">
      <span aria-live="polite">已选 {{ selectedRows.length }} / {{ mappingBatchLimit }}</span>
      <a-button v-if="canBatch" size="small" :disabled="busy" @click="batch = { rows: selectedRows, enabled: true }">批量启用</a-button>
      <a-button v-if="canBatch" size="small" danger :disabled="busy" @click="batch = { rows: selectedRows, enabled: false }">批量停用</a-button>
      <a-button v-if="canDelete" size="small" danger type="primary" :disabled="busy" @click="deletingRows = [...selectedRows]">批量删除</a-button>
      <a-button type="link" size="small" :disabled="busy" @click="selected.clear()">取消选择</a-button>
    </div>
    <business-table :data="visibleRows" :loading="busy" stripe :row-config="{ keyField: 'path' }"
      empty-text="暂无匹配的映射" :custom-selection="canSelect" :first-row="(page - 1) * pageSize">
      <template v-if="canSelect" #selection>
      <vxe-column :width="compact ? 38 : 48" align="center">
        <template #header>
          <Checkbox v-if="canSelectAll" aria-label="选择当前页全部映射" :checked="allSelected"
            :indeterminate="pageSelection > 0 && !allSelected" :disabled="busy"
            @update:checked="selectAll" />
        </template>
        <template #default="{ row }">
          <Checkbox :aria-label="`选择映射 ${row.label}`" :checked="selected.has(row.path)"
            :disabled="busy || (!selected.has(row.path) && selected.size >= mappingBatchLimit)"
            @update:checked="checked => select(row.path, checked)" />
        </template>
      </vxe-column>
      </template>
      <vxe-column field="label" :title="compact ? '映射' : '名称'" :min-width="compact ? 90 : 130" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div>{{ row.label }}</div>
          <div v-if="compact" class="mapping-compact">
            <code>{{ row.port == null ? row.path : publicPort(row.port) }}</code>
            <span>{{ mappingProtocol(row) }}</span>
            <span v-if="row.business_protocols?.length" :title="businessProtocolText(row)">{{ businessProtocolText(row, 2) }}</span>
            <span v-else-if="row.server_speaks_first">目标先发</span>
            <a-tag v-if="row.provider === SERVER_PROVIDER" color="blue">{{ SERVER_PROVIDER_LABEL }}</a-tag>
            <MappingRowStatus :mapping="row" :observed-at="observedAt" />
            <MappingApplyStatus :config="row" />
          </div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="入口" min-width="170" class-name="wrap-table-cell">
        <template #default="{ row }">
          <code>{{ row.port == null ? row.path : publicPort(row.port) }}</code>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="客户端类型" min-width="135" class-name="wrap-table-cell">
        <template #default="{ row }">
          <a-tag v-if="row.provider === SERVER_PROVIDER" color="blue">{{ SERVER_PROVIDER_LABEL }}</a-tag>
          <span v-else>{{ providerTypeLabel(mappingProviderType(row)) || '未知客户端' }}</span>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" field="kind" title="协议" min-width="142" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div>{{ mappingProtocol(row) }}</div>
          <div v-if="row.business_protocols?.length" :title="businessProtocolText(row)">{{ businessProtocolText(row, 2) }}</div>
          <div v-else-if="row.server_speaks_first">目标先发</div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" field="target" title="目标地址" min-width="150" class-name="wrap-table-cell" />
      <vxe-column v-if="!compact" title="提供端" min-width="150" class-name="wrap-table-cell">
        <template #default="{ row }">
          <a-tag v-if="row.provider === SERVER_PROVIDER" color="blue">{{ SERVER_PROVIDER_LABEL }}</a-tag>
          <template v-else>{{ deviceLabel(row.provider) }}</template>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="工作中继" min-width="165">
        <template #default="{ row }">{{ row.provider === SERVER_PROVIDER ? '—' : mappingRelayText(row) }}</template>
      </vxe-column>
      <vxe-column v-if="!compact" title="状态" width="105">
        <template #default="{ row }"><MappingRowStatus :mapping="row" :observed-at="observedAt" /></template>
      </vxe-column>
      <vxe-column v-if="!compact" title="配置生效" width="145">
        <template #default="{ row }"><MappingApplyStatus :config="row" /></template>
      </vxe-column>
      <vxe-column title="操作" :width="compact ? 80 : 304" fixed="right">
        <template #default="{ row }">
          <div class="mapping-row-actions">
            <MappingRowActions :mapping="row" :busy="busy" :activating="activating(row)"
              @detail="emit('detail', row)" @health="emit('health', row)" @edit="emit('edit', row)" @toggle="emit('toggle', row)" @delete="deletingPath = row.path" />
          </div>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <MappingBatchDialog v-if="canBatch && batch" :rows="batch.rows" :enabled="batch.enabled"
      @changed="batchChanged" @close="batch = undefined" />
    <MappingDeleteDialog v-if="canDelete && deletingPath" :key="deletingPath" :path="deletingPath"
      @changed="emit('updated')" @close="deletingPath = undefined" />
    <MappingBulkDeleteDialog v-if="canDelete && deletingRows" :rows="deletingRows"
      @changed="batchChanged" @close="deletingRows = undefined" />
  </section>
</template>

<style scoped>
.mapping-row-actions { display: flex; align-items: center; gap: 4px; }
.mapping-selection { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block: 8px; }
.mapping-compact { display: flex; flex-wrap: wrap; align-items: start; gap: 3px 6px; color: var(--console-muted); margin-block-start: 4px; }
:global(.mapping-provider-filter-dropdown) {
  inline-size: max-content;
  min-inline-size: 320px;
  max-inline-size: min(520px, calc(100vw - 24px));
}
:global(.mapping-provider-filter-dropdown .ant-select-item-option-content) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
@media (max-width: 767px) {
  .mapping-row-actions { flex-direction: column; align-items: stretch; gap: 2px; }
  .mapping-row-actions :deep(.ant-btn) { min-block-size: 30px; padding-inline: 2px; }
  :global(.mapping-provider-filter-dropdown) { min-inline-size: min(300px, calc(100vw - 24px)); }
}
</style>
