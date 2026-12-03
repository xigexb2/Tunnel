<script setup lang="ts" generic="Row">
import { onMounted, onUnmounted, ref } from 'vue'

const props = withDefaults(defineProps<{
  items: readonly Row[]
  rowKey?: (row: Row) => string | number
  loading?: boolean
  empty: string
  tableMinWidth?: number
}>(), { loading: false })

defineSlots<{
  table?(): unknown
  record(props: { row: Row }): unknown
}>()

const container = ref<HTMLElement>()
const width = ref(0)
let observer: ResizeObserver | undefined

onMounted(() => {
  const target = container.value
  if (!target || !props.tableMinWidth) return
  width.value = target.clientWidth
  observer = new ResizeObserver(([entry]) => { width.value = entry.contentRect.width })
  observer.observe(target)
})
onUnmounted(() => observer?.disconnect())
</script>

<template>
  <div ref="container" class="history-records-container" :aria-busy="loading">
    <slot v-if="tableMinWidth && width >= tableMinWidth" name="table" />
    <template v-else>
      <ol v-if="items.length" class="history-records">
        <li v-for="(row, index) in items" :key="rowKey?.(row) ?? index" class="history-record">
          <slot name="record" :row="row" />
        </li>
      </ol>
      <p v-else-if="!loading" class="history-record-empty">{{ empty }}</p>
      <div v-if="loading" class="history-record-progress" role="status">
        <a-spin aria-label="正在读取记录" />
      </div>
    </template>
  </div>
</template>

<style scoped>
.history-records-container { min-inline-size: 0; }
.history-records-container :deep(.vxe-body--column > .vxe-cell) { white-space: pre-wrap; overflow-wrap: anywhere; }
.history-records-container :deep(.vxe-body--column .ant-tag) { max-inline-size: 100%; white-space: normal; overflow-wrap: anywhere; }
.history-records { display: grid; gap: 8px; margin: 0; padding: 0; list-style: none; }
.history-record { min-inline-size: 0; padding: 12px; border: 1px solid var(--console-border); border-radius: 8px; }
.history-record:nth-child(even) { background: var(--console-surface-muted); }
.history-record-progress, .history-record-empty { margin: 0; padding: 22px 12px; text-align: center; color: var(--console-muted); }
.history-record :deep(.history-record-header) { display: flex; align-items: center; flex-wrap: wrap; gap: 6px 10px; }
.history-record :deep(.history-record-header .ant-tag) { margin: 0; max-inline-size: 100%; white-space: normal; overflow-wrap: anywhere; }
.history-record :deep(.history-record-fields) {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 200px), 1fr));
  gap: 6px 16px;
  margin: 6px 0 0;
}
.history-record :deep(.history-record-fields > div) { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 8px; min-inline-size: 0; }
.history-record :deep(.history-record-fields dt) { color: var(--console-muted); }
.history-record :deep(.history-record-fields dd) { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
.history-record :deep(.history-record-fields .history-record-full) { grid-column: 1 / -1; }
.history-record :deep(.history-record-header .ant-btn-link) { margin-inline-start: auto; padding-inline: 4px; }
</style>
