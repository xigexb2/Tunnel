<script setup lang="ts">
import { ref } from 'vue'
import { useCompactContent } from '../layout/useCompactContent'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import SecurityBindingCards from './SecurityBindingCards.vue'

type Binding = { path: string; mapping: string; group: string; publicRoute: boolean; editable: boolean; blocked: boolean }
const props = defineProps<{ rows: Binding[]; busy: boolean; loading: boolean; canConfigure: boolean; canBind: boolean }>()
const emit = defineEmits<{ edit: [path?: string] }>()
const compact = useCompactContent()
const keyword = ref('')
const kind = ref<string>()
const status = ref<string>()
const kinds = [{ value: 'native', label: '原生映射' }, { value: 'public', label: '公网路由' }]
const statuses = [{ value: 'active', label: '规则生效' }, { value: 'blocked', label: '拒绝接入' }]
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => props.rows.filter(row =>
  (!kind.value || row.publicRoute === (kind.value === 'public'))
  && (!status.value || row.blocked === (status.value === 'blocked'))
  && matchesKeyword(keyword.value, row.mapping, row.path, row.group, row.blocked ? '拒绝接入' : '规则生效')),
  () => [keyword.value, kind.value, status.value])
</script>

<template>
  <section class="table-panel" aria-label="映射绑定">
    <div class="section-bar">
      <h2>映射绑定</h2>
      <a-button v-if="canConfigure" :disabled="busy || !canBind" @click="emit('edit')">绑定映射</a-button>
    </div>
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索映射绑定" placeholder="搜索入口名称、标识或安全组" allow-clear />
      <a-select v-model:value="kind" aria-label="按入口类型筛选绑定" placeholder="全部入口" :options="kinds" allow-clear />
      <a-select v-model:value="status" aria-label="按策略状态筛选绑定" placeholder="全部状态" :options="statuses" allow-clear />
    </div>
    <SecurityBindingCards v-if="compact" :rows="visibleRows" :loading="loading"
      :can-configure="canConfigure" :busy="busy" @edit="emit('edit', $event)" />
    <vxe-table v-else :data="visibleRows" stripe :row-config="{ keyField: 'path' }" empty-text="暂无安全组绑定">
      <vxe-column field="mapping" title="入口名称" min-width="130" show-overflow />
      <vxe-column field="path" title="入口标识" min-width="130" show-overflow />
      <vxe-column field="group" title="安全组" min-width="130" show-overflow />
      <vxe-column title="策略状态" width="110">
        <template #default="{ row }"><a-tag v-if="row.blocked" color="red">拒绝接入</a-tag><span v-else>规则生效</span></template>
      </vxe-column>
      <vxe-column v-if="canConfigure" title="操作" width="100">
        <template #default="{ row }">
          <a-button v-if="row.editable" type="link" :disabled="busy" @click="emit('edit', row.path)">修改</a-button>
          <span v-else-if="row.publicRoute">在公网路由中修改</span>
        </template>
      </vxe-column>
    </vxe-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
  </section>
</template>

<style scoped>
.section-bar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; margin-bottom: 12px; }
h2 { margin: 0; font-size: 16px; }
</style>
