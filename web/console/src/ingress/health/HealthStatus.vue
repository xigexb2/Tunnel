<script setup lang="ts">
import { computed } from 'vue'
import { Tooltip } from 'ant-design-vue'
import type { PublicHealth } from '../public-api'
import { healthDetails, healthLabel } from './status'

const props = defineProps<{ health: PublicHealth; kind?: string }>()
const label = computed(() => healthLabel(props.health.status))
</script>

<template>
  <Tooltip :title="healthDetails(health)">
    <a-tag :color="label.color">{{ kind ? kind.toUpperCase() + ' · ' : '' }}{{ health.reason === 'recovering' ? '等待恢复' : label.title }}</a-tag>
  </Tooltip>
</template>
