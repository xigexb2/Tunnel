<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Checkbox } from 'ant-design-vue'
import type { Mapping } from '../api'
import MappingApplyStatus from './MappingApplyStatus.vue'
import MappingBatchDialog from './MappingBatchDialog.vue'
import MappingDeleteDialog from './MappingDeleteDialog.vue'
import { mappingRelayText } from './mapping-fields'
import { mappingBatchLimit } from './mapping-lifecycle-api'

const props = defineProps<{
  mappings: Mapping[]
  canConfigure: boolean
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
    <div v-if="canConfigure && selectedRows.length" class="mapping-selection">
      <span aria-live="polite">已选 {{ selectedRows.length }} / {{ mappingBatchLimit }}</span>
      <a-button size="small" :disabled="busy" @click="batch = { rows: selectedRows, enabled: true }">批量启用</a-button>
      <a-button size="small" danger :disabled="busy" @click="batch = { rows: selectedRows, enabled: false }">批量停用</a-button>
      <a-button type="link" size="small" :disabled="busy" @click="selectAll(false)">取消选择</a-button>
    </div>
    <vxe-table :data="mappings" stripe :row-config="{ keyField: 'path' }" empty-text="暂无匹配的映射">
      <vxe-column v-if="canConfigure" width="48" align="center">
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
        <template #default="{ row }">
          <a-tag v-if="!row.enabled && activating(row)" color="orange">待启用</a-tag>
          <a-tag v-else-if="!row.enabled && row.drain_until * 1000 > (observedAt ?? Date.now())" color="orange">排空中</a-tag>
          <a-tag v-else-if="!row.enabled">已停用</a-tag>
          <a-tag v-else-if="row.listening === false" color="orange">监听失败</a-tag>
          <a-tag v-else color="green">{{ row.port == null ? '已启用' : '监听中' }}</a-tag>
        </template>
      </vxe-column>
      <vxe-column title="配置生效" width="145">
        <template #default="{ row }"><MappingApplyStatus :config="row" /></template>
      </vxe-column>
      <vxe-column title="操作" min-width="225">
        <template #default="{ row }">
          <a-button type="link" @click="emit('detail', row)">详情</a-button>
          <a-button v-if="canConfigure" type="link" :disabled="busy || activating(row)" @click="emit('edit', row)">编辑</a-button>
          <a-button v-if="canConfigure" type="link" :disabled="busy" @click="emit('toggle', row)">
            {{ (row.enabled || (row.desired_mapping?.enabled && activating(row))) ? '停用' : '启用' }}
          </a-button>
          <a-button v-if="canConfigure" type="link" danger :disabled="busy" @click="deletingPath = row.path">删除</a-button>
        </template>
      </vxe-column>
    </vxe-table>
    <MappingBatchDialog v-if="canConfigure && batch" :rows="batch.rows" :enabled="batch.enabled"
      @changed="batchChanged" @close="batch = undefined" />
    <MappingDeleteDialog v-if="canConfigure && deletingPath" :key="deletingPath" :path="deletingPath"
      @changed="emit('updated')" @close="deletingPath = undefined" />
  </section>
</template>

<style scoped>
.mapping-selection { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block: 8px; }
</style>
