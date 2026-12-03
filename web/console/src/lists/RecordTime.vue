<script lang="ts">
const dateFormat = new Intl.DateTimeFormat('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' })
const clockFormat = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' })
</script>

<script setup lang="ts">
import { computed } from 'vue'

const props = defineProps<{ seconds?: number | null }>()
const timestamp = computed(() => {
  if (!props.seconds || props.seconds < 0) return undefined
  const instant = new Date(props.seconds * 1000)
  if (!Number.isFinite(instant.getTime())) return undefined
  return { iso: instant.toISOString(), date: dateFormat.format(instant), clock: clockFormat.format(instant) }
})
</script>

<template>
  <time v-if="timestamp" :datetime="timestamp.iso" class="record-time">
    <span>{{ timestamp.date }}</span>
    <span>{{ timestamp.clock }}</span>
  </time>
  <span v-else>—</span>
</template>

<style scoped>
.record-time { display: inline-flex; flex-wrap: wrap; gap: 0 5px; font-variant-numeric: tabular-nums; }
.record-time span { white-space: nowrap; }
</style>
