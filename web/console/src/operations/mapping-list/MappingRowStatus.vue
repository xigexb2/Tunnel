<script setup lang="ts">
import { computed } from 'vue'
import type { Mapping } from '../../api'
import { mappingStatus, mappingStatuses } from './mapping-status'

const props = defineProps<{ mapping: Mapping; observedAt?: number | null }>()
const status = computed<{ color?: string; label: string }>(() => mappingStatuses[mappingStatus(props.mapping, props.observedAt)])
</script>

<template><a-tag :color="status.color">{{ status.label }}</a-tag></template>
