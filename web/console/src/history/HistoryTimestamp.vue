<script setup lang="ts">
import { computed } from 'vue'
import { dateTime } from './api'

const props = defineProps<{ value: number; timeZone?: string }>()
const parts = computed(() => dateTime(props.value, props.timeZone).split(/\s+/))
</script>

<template>
  <time class="history-timestamp"><span v-for="(part, index) in parts" :key="index">{{ index ? ' ' : '' }}{{ part }}</span></time>
</template>

<style scoped>
.history-timestamp { display: inline-flex; flex-wrap: wrap; column-gap: 0.4ch; font-variant-numeric: tabular-nums; }
.history-timestamp > span { white-space: nowrap; }
</style>
