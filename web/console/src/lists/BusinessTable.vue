<script setup lang="ts">
defineOptions({ inheritAttrs: false })

withDefaults(defineProps<{
  customSelection?: boolean
  firstRow?: number
}>(), { firstRow: 0 })
</script>

<template>
  <div class="business-table">
    <vxe-table v-bind="$attrs" :seq-config="{ startIndex: firstRow }" :checkbox-config="{ highlight: true }">
      <vxe-column v-if="!customSelection" type="checkbox" width="42" align="center" />
      <slot name="selection" />
      <vxe-column type="seq" title="行号" width="60" align="center" />
      <slot />
      <template #loading><slot name="loading"><a-spin aria-label="正在加载表格数据" /></slot></template>
    </vxe-table>
  </div>
</template>

<style scoped>
.business-table { min-inline-size: 0; max-inline-size: 100%; }
</style>
