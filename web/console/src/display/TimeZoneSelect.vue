<script setup lang="ts">
import { computed } from 'vue'
import { filterTimeZones, timeZoneOptions } from './time-zones'

const value = defineModel<string>('value', { required: true })
const options = computed(() => timeZoneOptions(value.value))
</script>

<template>
  <a-select v-model:value="value" class="time-zone-select" :options="options" show-search
    :filter-option="filterTimeZones" placeholder="搜索并选择时区" not-found-content="未找到匹配的时区"
    aria-required="true" />
</template>

<style scoped>
.time-zone-select { inline-size: 100%; }
</style>
