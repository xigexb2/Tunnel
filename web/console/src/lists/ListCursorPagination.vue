<script setup lang="ts">
import { listPageSizes } from './useListPage'

defineProps<{ page: number; pageSize: number; count: number; hasNext: boolean; disabled?: boolean }>()
const emit = defineEmits<{ move: [direction: -1 | 1]; resize: [pageSize: number] }>()
const sizes = listPageSizes.map(value => ({ value, label: value + ' 条/页' }))
</script>

<template>
  <nav class="cursor-pagination" aria-label="列表分页">
    <span role="status">第 {{ page }} 页 · 本页 {{ count }} 条</span>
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
.cursor-pagination { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; padding-block: 12px 2px; }
.cursor-pagination > span { color: var(--console-muted); font-size: 13px; }
.cursor-pagination select {
  min-block-size: 34px;
  padding-inline: 8px;
  border: 1px solid var(--console-control-border);
  border-radius: 7px;
  background: var(--console-surface);
  color: var(--console-text);
  font: inherit;
}
.cursor-pagination select:focus-visible { outline: 2px solid var(--console-focus); outline-offset: 2px; }
.cursor-pagination-buttons { display: flex; flex-wrap: wrap; gap: 8px; margin-inline-start: auto; }
@media (max-width: 767px) {
  .cursor-pagination select, .cursor-pagination-buttons .ant-btn { min-block-size: 44px; }
}
</style>
