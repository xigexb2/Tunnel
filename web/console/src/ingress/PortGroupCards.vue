<script setup lang="ts">
import type { PortGroup } from './api'

defineProps<{
  rows: PortGroup[]
  busy: boolean
  canManage: boolean
  scopeLabel: (row: PortGroup) => string
}>()

const emit = defineEmits<{ edit: [row: PortGroup]; remove: [row: PortGroup] }>()
</script>

<template>
  <ul v-if="rows.length" class="compact-list">
    <li v-for="row in rows" :key="row.id" class="compact-card">
      <div class="compact-card__header">
        <h3 class="compact-card__title">{{ row.name }}</h3>
        <a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag>
      </div>
      <dl class="compact-card__facts">
        <div><dt>授权目标</dt><dd>{{ scopeLabel(row) }}</dd></div>
      </dl>
      <div v-if="canManage" class="compact-card__actions">
        <a-button size="small" :disabled="busy" @click="emit('edit', row)">编辑</a-button>
        <a-button size="small" type="text" danger :disabled="busy" @click="emit('remove', row)">删除</a-button>
      </div>
    </li>
  </ul>
  <p v-else class="compact-empty" role="status">{{ busy ? '正在加载端口组' : '暂无端口组' }}</p>
</template>
