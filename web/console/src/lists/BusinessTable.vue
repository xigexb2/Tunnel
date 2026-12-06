<script setup lang="ts">
import { useCompactContent } from '../layout/useCompactContent'

defineOptions({ inheritAttrs: false })

withDefaults(defineProps<{
  customSelection?: boolean
  firstRow?: number
}>(), { firstRow: 0 })

const compact = useCompactContent()
</script>

<template>
  <div class="business-table">
    <vxe-table v-bind="$attrs" :seq-config="{ startIndex: firstRow }" :checkbox-config="{ highlight: true }">
      <vxe-column v-if="!customSelection" type="checkbox" :width="compact ? 36 : 42" align="center" />
      <slot name="selection" />
      <vxe-column type="seq" title="行号" :width="compact ? 46 : 60" align="center" />
      <slot />
      <template #loading><slot name="loading"><a-spin aria-label="正在加载表格数据" /></slot></template>
    </vxe-table>
  </div>
</template>

<style scoped>
.business-table {
  min-inline-size: 0;
  max-inline-size: 100%;
  overflow: clip;
  border-radius: 8px;
}
.business-table :deep(.vxe-header--column) { white-space: nowrap; }
.business-table :deep(.wrap-table-cell > .vxe-cell) {
  white-space: normal;
  overflow-wrap: anywhere;
}
.business-table :deep(.vxe-body--column.col--seq) {
  color: var(--console-muted);
  font-variant-numeric: tabular-nums;
}
</style>
