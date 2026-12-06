<script setup lang="ts">
import { listPageSizes } from './useListPage'

defineProps<{ page: number; pageSize: number; count: number; hasNext: boolean; disabled?: boolean }>()
const emit = defineEmits<{ move: [direction: -1 | 1]; resize: [pageSize: number] }>()
const sizes = listPageSizes.map(value => ({ value, label: value + ' 条/页' }))
</script>

<template>
  <nav class="list-pagination" aria-label="列表分页">
    <span class="list-total" role="status">第 {{ page }} 页 · 本页 {{ count }} 条</span>
    <select :value="pageSize" :disabled="disabled" aria-label="每页条数"
      @change="emit('resize', Number(($event.target as HTMLSelectElement).value))">
      <option v-for="size in sizes" :key="size.value" :value="size.value">{{ size.label }}</option>
    </select>
    <div class="cursor-pagination-buttons">
      <a-button :disabled="disabled || page <= 1" @click="emit('move', -1)">上一页</a-button>
      <a-button :disabled="disabled || !hasNext" @click="emit('move', 1)">下一页</a-button>
    </div>
  </nav>
</template>

<style scoped>
.list-pagination > select {
  block-size: 36px;
  padding-inline: 8px;
  border: 1px solid var(--console-control-border);
  border-radius: 7px;
  background: var(--console-surface);
  color: var(--console-text);
  font: inherit;
}
.cursor-pagination-buttons { display: flex; flex-wrap: wrap; gap: 8px; margin-inline-start: auto; }
@media (max-width: 767px) {
  .list-pagination > select, .cursor-pagination-buttons .ant-btn { block-size: 40px; }
}
</style>
