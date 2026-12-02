<script setup lang="ts">
import { Pagination as APagination } from 'ant-design-vue'
import { useCompactContent } from '../layout/useCompactContent'
import { listPageSizes } from './useListPage'

defineProps<{ page: number; pageSize: number; total: number; disabled?: boolean }>()
const emit = defineEmits<{ change: [page: number, pageSize: number] }>()
const compact = useCompactContent()
const sizeOptions = listPageSizes.map(size => ({ value: size, label: size + ' 条/页' }))
const paginationLocale = {
  prev_page: '上一页', next_page: '下一页', prev_5: '向前 5 页', next_5: '向后 5 页',
}
function changeSize(size: unknown) { emit('change', 1, Number(size)) }
function changePage(current: number, size: number) { emit('change', current, size) }
</script>

<template>
  <nav class="list-pagination" aria-label="列表分页">
    <span class="list-total">共 {{ total.toLocaleString('zh-CN') }} 条</span>
    <a-select :value="pageSize" :disabled="disabled" :options="sizeOptions" aria-label="每页条数" @change="changeSize" />
    <a-pagination :current="page" :disabled="disabled" :page-size="pageSize" :total="total" :simple="compact"
      :show-size-changer="false" :hide-on-single-page="true" :locale="paginationLocale"
      @change="changePage" />
  </nav>
</template>

<style scoped>
.list-pagination { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; padding-block: 12px 2px; }
.list-total { color: var(--console-muted); font-size: 13px; }
.list-pagination :deep(.ant-pagination) { margin-inline-start: auto; }
</style>
