<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Checkbox } from 'ant-design-vue'
import type { Mapping } from '../api'
import { useCompactContent } from '../layout/useCompactContent'
import { useConsole } from '../store'
import MappingApplyStatus from './MappingApplyStatus.vue'
import MappingBatchDialog from './MappingBatchDialog.vue'
import MappingDeleteDialog from './MappingDeleteDialog.vue'
import MappingRowActions from './mapping-list/MappingRowActions.vue'
import MappingRowStatus from './mapping-list/MappingRowStatus.vue'
import { mappingRelayText } from './mapping-fields'
import { mappingBatchLimit } from './mapping-lifecycle-api'

const props = defineProps<{
  mappings: Mapping[]
  busy: boolean
  observedAt?: number | null
  publicPort: (port: number) => string
  deviceLabel: (id: string) => string
}>()
const emit = defineEmits<{
  detail: [mapping: Mapping]
  edit: [mapping: Mapping]
  toggle: [mapping: Mapping]
  updated: []
}>()
const compact = useCompactContent()
const consoleState = useConsole()
const canBatch = computed(() => consoleState.can('mappings.batch'))
const canDelete = computed(() => consoleState.can('mappings.delete'))
const selected = ref(new Set<string>())
const batch = ref<{ rows: Mapping[]; enabled: boolean }>()
const deletingPath = ref<string>()
const selectedRows = computed(() => props.mappings.filter(row => selected.value.has(row.path)))
const allSelected = computed(() => props.mappings.length > 0 && selectedRows.value.length === props.mappings.length)
const canSelectAll = computed(() => props.mappings.length > 0 && props.mappings.length <= mappingBatchLimit)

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
  selected.value = checked && canSelectAll.value ? new Set(props.mappings.map(row => row.path)) : new Set()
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
      <slot name="tools" />
    </div>
    <div v-if="canBatch && selectedRows.length" class="mapping-selection">
      <span aria-live="polite">已选 {{ selectedRows.length }} / {{ mappingBatchLimit }}</span>
      <a-button size="small" :disabled="busy" @click="batch = { rows: selectedRows, enabled: true }">批量启用</a-button>
      <a-button size="small" danger :disabled="busy" @click="batch = { rows: selectedRows, enabled: false }">批量停用</a-button>
      <a-button type="link" size="small" :disabled="busy" @click="selectAll(false)">取消选择</a-button>
    </div>
    <template v-if="compact">
      <Checkbox v-if="canBatch && canSelectAll" class="mapping-select-all" :checked="allSelected"
        :indeterminate="selectedRows.length > 0 && !allSelected" :disabled="busy" @update:checked="selectAll">
        选择全部可见映射
      </Checkbox>
      <ul v-if="mappings.length" class="compact-list">
        <li v-for="row in mappings" :key="row.path" class="compact-card">
          <div class="compact-card__header">
            <div class="mapping-card-heading">
              <Checkbox v-if="canBatch" :aria-label="`选择映射 ${row.label}`" :checked="selected.has(row.path)"
                :disabled="busy || (!selected.has(row.path) && selected.size >= mappingBatchLimit)"
                @update:checked="checked => select(row.path, checked)" />
              <h2 class="compact-card__title">{{ row.label }}</h2>
            </div>
            <MappingRowStatus :mapping="row" :observed-at="observedAt" />
          </div>
          <p class="compact-card__description">
            <a-tag>{{ row.port == null ? 'WSS' : '原生' }} · {{ row.kind.toUpperCase() }}</a-tag>
            <code>{{ row.port == null ? row.path : publicPort(row.port) }}</code>
          </p>
          <dl class="compact-card__facts">
            <div><dt>内网目标</dt><dd>{{ row.target }}</dd></div>
            <div><dt>设备</dt><dd>{{ deviceLabel(row.provider) }}{{ row.visitor ? ' / ' + deviceLabel(row.visitor) : '' }}</dd></div>
            <div><dt>工作中继</dt><dd>{{ mappingRelayText(row) }}</dd></div>
            <div><dt>配置生效</dt><dd><MappingApplyStatus :config="row" /></dd></div>
          </dl>
          <div class="compact-card__actions">
            <MappingRowActions :mapping="row" :busy="busy" :activating="activating(row)"
              @detail="emit('detail', row)" @edit="emit('edit', row)" @toggle="emit('toggle', row)" @delete="deletingPath = row.path" />
          </div>
        </li>
      </ul>
      <p v-else class="compact-empty">暂无匹配的映射</p>
    </template>
    <vxe-table v-else :data="mappings" stripe :row-config="{ keyField: 'path' }" empty-text="暂无匹配的映射">
      <vxe-column v-if="canBatch" width="48" align="center">
        <template #header>
          <Checkbox v-if="canSelectAll" aria-label="选择全部可见映射" :checked="allSelected"
            :indeterminate="selectedRows.length > 0 && !allSelected" :disabled="busy"
            @update:checked="selectAll" />
        </template>
        <template #default="{ row }">
          <Checkbox :aria-label="`选择映射 ${row.label}`" :checked="selected.has(row.path)"
            :disabled="busy || (!selected.has(row.path) && selected.size >= mappingBatchLimit)"
            @update:checked="checked => select(row.path, checked)" />
        </template>
      </vxe-column>
      <vxe-column field="label" title="名称" min-width="130" />
      <vxe-column title="入口" min-width="170">
        <template #default="{ row }">
          <a-tag>{{ row.port == null ? 'WSS' : '原生' }}</a-tag>
          <code>{{ row.port == null ? row.path : publicPort(row.port) }}</code>
        </template>
      </vxe-column>
      <vxe-column field="kind" title="类型" width="82">
        <template #default="{ row }">{{ row.kind.toUpperCase() }}</template>
      </vxe-column>
      <vxe-column field="target" title="内网目标" min-width="150" />
      <vxe-column title="设备" min-width="150">
        <template #default="{ row }">{{ deviceLabel(row.provider) }}{{ row.visitor ? ' / ' + deviceLabel(row.visitor) : '' }}</template>
      </vxe-column>
      <vxe-column title="工作中继" min-width="165">
        <template #default="{ row }">{{ mappingRelayText(row) }}</template>
      </vxe-column>
      <vxe-column title="状态" width="105">
        <template #default="{ row }"><MappingRowStatus :mapping="row" :observed-at="observedAt" /></template>
      </vxe-column>
      <vxe-column title="配置生效" width="145">
        <template #default="{ row }"><MappingApplyStatus :config="row" /></template>
      </vxe-column>
      <vxe-column title="操作" min-width="225">
        <template #default="{ row }">
          <MappingRowActions :mapping="row" :busy="busy" :activating="activating(row)"
            @detail="emit('detail', row)" @edit="emit('edit', row)" @toggle="emit('toggle', row)" @delete="deletingPath = row.path" />
        </template>
      </vxe-column>
    </vxe-table>
    <MappingBatchDialog v-if="canBatch && batch" :rows="batch.rows" :enabled="batch.enabled"
      @changed="batchChanged" @close="batch = undefined" />
    <MappingDeleteDialog v-if="canDelete && deletingPath" :key="deletingPath" :path="deletingPath"
      @changed="emit('updated')" @close="deletingPath = undefined" />
  </section>
</template>

<style scoped>
.mapping-selection { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block: 8px; }
.mapping-select-all { align-items: center; min-block-size: 36px; margin-block-end: 8px; }
.mapping-card-heading { display: flex; align-items: center; gap: 6px; min-inline-size: 0; min-block-size: 30px; }
.mapping-card-heading .ant-checkbox-wrapper { align-self: stretch; align-items: center; margin: 0; }
</style>
