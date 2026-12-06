<script setup lang="ts">
import { listPageSizes } from './useListPage'

defineProps<{ page: number; pageSize: number; count: number; hasNext: boolean; disabled?: boolean }>()
const emit = defineEmits<{ move: [direction: -1 | 1]; resize: [pageSize: number] }>()
const sizes = listPageSizes.map(value => ({ value, label: value + ' 条/页' }))

function changeSize(value: unknown) {
  emit('resize', Number(value))
}
</script>

<template>
  <nav class="list-pagination" aria-label="列表分页">
    <span class="list-total" role="status">第 {{ page }} 页 · 本页 {{ count }} 条</span>
    <a-select :value="pageSize" :disabled="disabled" :options="sizes" aria-label="每页条数" @change="changeSize" />
    <div class="cursor-pagination-buttons">
      <a-button :disabled="disabled || page <= 1" @click="emit('move', -1)">上一页</a-button>
      <a-button :disabled="disabled || !hasNext" @click="emit('move', 1)">下一页</a-button>
    </div>
  </nav>
</template>

<style scoped>
.cursor-pagination-buttons { display: flex; flex-wrap: wrap; gap: 8px; margin-inline-start: auto; }
</style>
