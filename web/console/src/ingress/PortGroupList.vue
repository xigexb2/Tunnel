<script setup lang="ts">
import { ref } from 'vue'
import { useCompactContent } from '../layout/useCompactContent'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import PortGroupCards from './PortGroupCards.vue'
import type { PortGroup, PortScope } from './api'

const props = defineProps<{
  rows: PortGroup[]
  canManage: boolean
  busy: boolean
  ready: boolean
  scopeLabel: (row: PortGroup) => string
}>()
const emit = defineEmits<{ edit: [row?: PortGroup]; remove: [row: PortGroup] }>()
const compact = useCompactContent()
const keyword = ref('')
const scope = ref<PortScope>()
const status = ref<string>()
const scopes = [
  { value: 'global', label: '所有账号' },
  { value: 'account', label: '指定账号' },
  { value: 'provider', label: '指定提供端设备' },
]
const statuses = [{ value: 'enabled', label: '已启用' }, { value: 'disabled', label: '已停用' }]
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => props.rows.filter(row =>
  (!scope.value || row.scope === scope.value) && (!status.value || row.enabled === (status.value === 'enabled'))
  && matchesKeyword(keyword.value, row.name, props.scopeLabel(row), row.enabled ? '已启用' : '已停用')),
  () => [keyword.value, scope.value, status.value])
</script>

<template>
  <section class="table-panel">
    <div class="resource-toolbar">
      <h2>端口组</h2>
      <a-button v-if="canManage" type="primary" :disabled="busy || !ready" @click="emit('edit')">新建端口组</a-button>
    </div>
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索端口组" placeholder="搜索组名或授权目标" allow-clear />
      <a-select v-model:value="scope" aria-label="按授权范围筛选端口组" placeholder="全部授权范围" :options="scopes" allow-clear />
      <a-select v-model:value="status" aria-label="按状态筛选端口组" placeholder="全部状态" :options="statuses" allow-clear />
    </div>
    <PortGroupCards v-if="compact" :rows="visibleRows" :busy="busy" :can-manage="canManage"
      :scope-label="scopeLabel" @edit="emit('edit', $event)" @remove="emit('remove', $event)" />
    <vxe-table v-else :data="visibleRows" :loading="busy" :row-config="{ keyField: 'id' }" empty-text="暂无端口组">
      <vxe-column field="name" title="组名" min-width="140" />
      <vxe-column title="授权目标" min-width="140">
        <template #default="{ row }">{{ scopeLabel(row) }}</template>
      </vxe-column>
      <vxe-column title="状态" width="100">
        <template #default="{ row }">
          <a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag>
        </template>
      </vxe-column>
      <vxe-column v-if="canManage" title="操作" width="140">
        <template #default="{ row }">
          <a-button size="small" type="link" :disabled="busy" @click="emit('edit', row)">编辑</a-button>
          <a-button size="small" type="link" danger :disabled="busy" @click="emit('remove', row)">删除</a-button>
        </template>
      </vxe-column>
    </vxe-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
  </section>
</template>

<style scoped>
.resource-toolbar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; margin-bottom: 12px; }
.resource-toolbar h2 { margin: 0; font-size: 18px; font-weight: 650; }
</style>
