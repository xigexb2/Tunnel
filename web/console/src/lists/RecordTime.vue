<script setup lang="ts">
import { computed } from 'vue'
import { formatDateTime } from '../display/date-time'

const props = defineProps<{ seconds?: number | null }>()
const timestamp = computed(() => {
  if (!props.seconds || props.seconds < 0) return undefined
  const instant = new Date(props.seconds * 1000)
  if (!Number.isFinite(instant.getTime())) return undefined
  return { iso: instant.toISOString(), text: formatDateTime(props.seconds) }
})
</script>

<template>
  <time v-if="timestamp" :datetime="timestamp.iso" class="record-time">
    <span>{{ timestamp.text }}</span>
  </time>
  <span v-else>—</span>
</template>

<style scoped>
.record-time { display: inline-flex; flex-wrap: wrap; gap: 0 5px; font-variant-numeric: tabular-nums; }
.record-time span { white-space: nowrap; }
</style>
