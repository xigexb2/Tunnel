<script setup lang="ts">
import { computed } from 'vue'
import type { Mapping } from '../../api'

const props = defineProps<{ mapping: Mapping; observedAt?: number | null }>()
const status = computed(() => {
  const row = props.mapping
  if (!row.enabled && (row.config_state === 'pending' || row.config_state === 'committed')) return { color: 'orange', label: '待启用' }
  if (!row.enabled && row.drain_until != null && row.drain_until * 1000 > (props.observedAt ?? Date.now())) {
    return { color: 'orange', label: '排空中' }
  }
  if (!row.enabled) return { label: '已停用' }
  if (row.listening === false) return { color: 'orange', label: '监听失败' }
  return { color: 'green', label: row.port == null ? '已启用' : '监听中' }
})
</script>

<template><a-tag :color="status.color">{{ status.label }}</a-tag></template>
