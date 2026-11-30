<script setup lang="ts">
import { computed } from 'vue'
import type { Mapping } from '../api'
import { mappingChanges } from './mapping-fields'

const props = defineProps<{ config: Mapping; detail?: boolean }>()
const phases = {
  pending: { label: '待设备准备', color: 'orange' },
  committed: { label: '待设备确认', color: 'processing' },
  applied: { label: '已生效', color: 'green' },
  failed: { label: '生效失败', color: 'red' },
}
const phase = computed(() => props.config.config_state ? phases[props.config.config_state] : undefined)
const changes = computed(() => props.config.desired_mapping
  ? mappingChanges(props.config, props.config.desired_mapping).join('、')
  : '')
const keepsPrevious = computed(() => props.config.config_state === 'failed' && props.config.enabled
  && props.config.applied_revision !== props.config.desired_revision)
</script>

<template>
  <div v-if="config.desired_revision != null || phase" :aria-live="detail ? 'polite' : undefined" :title="detail ? undefined : config.config_error ?? undefined">
    <a-tag v-if="phase" :color="phase.color">{{ phase.label }}</a-tag>
    <span v-if="config.desired_revision != null" :class="{ 'mapping-revisions': !detail }">
      <template v-if="detail">期望 {{ config.desired_revision }} · 生效 {{ config.applied_revision ?? '—' }}</template>
      <template v-else><span class="sr-only">期望版本 / 生效版本</span>{{ config.desired_revision }} / {{ config.applied_revision ?? '—' }}</template>
    </span>
    <div v-if="detail && changes" class="operation-id">期望变更 {{ changes }}</div>
    <div v-if="detail && config.operation_id" class="operation-id">操作 ID <code>{{ config.operation_id }}</code></div>
    <a-alert v-if="detail && config.config_error" :type="config.config_state === 'failed' ? 'error' : 'info'"
      :message="keepsPrevious ? '新版本生效失败，保留原配置' : config.config_error"
      :description="keepsPrevious ? config.config_error : undefined" show-icon />
  </div>
  <span v-else>—</span>
</template>

<style scoped>
.mapping-revisions { display: block; color: var(--console-muted); font-variant-numeric: tabular-nums; }
.operation-id { margin-block: 4px; overflow-wrap: anywhere; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
</style>
