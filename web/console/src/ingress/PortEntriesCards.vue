<script setup lang="ts">
import { Checkbox } from 'ant-design-vue'
import type { PortEntry } from './api'

defineProps<{
  rows: PortEntry[]
  busy: boolean
  canManage: boolean
  selected: ReadonlySet<number>
  pageSelection: number
  allSelected: boolean
}>()

const emit = defineEmits<{
  selectPort: [port: number, checked: boolean]
  selectPage: [checked: boolean]
}>()
</script>

<template>
  <Checkbox v-if="canManage && rows.length" class="port-select-all" :checked="allSelected" :disabled="busy"
    :indeterminate="pageSelection > 0 && !allSelected" @update:checked="emit('selectPage', Boolean($event))">
    选择当前页全部端口
  </Checkbox>
  <ul v-if="rows.length" class="compact-list">
    <li v-for="row in rows" :key="row.port" class="compact-card">
      <div class="compact-card__header">
        <div class="port-card-title">
          <Checkbox v-if="canManage" :aria-label="`选择端口 ${row.port}`" :checked="selected.has(row.port)" :disabled="busy"
            @update:checked="emit('selectPort', row.port, Boolean($event))" />
          <h3 class="compact-card__title">{{ row.port }}</h3>
        </div>
        <a-tag :color="row.enabled && row.group_enabled ? 'green' : 'default'">
          {{ !row.group_enabled ? '组已停用' : row.enabled ? '已启用' : '已停用' }}
        </a-tag>
      </div>
      <dl class="compact-card__facts">
        <div><dt>端口组</dt><dd>{{ row.group_name }}</dd></div>
        <div>
          <dt>占用</dt>
          <dd>
            <template v-if="row.tcp_allocated || row.udp_allocated">
              <a-tag v-if="row.tcp_allocated" color="blue">TCP</a-tag>
              <a-tag v-if="row.udp_allocated" color="purple">UDP</a-tag>
            </template>
            <span v-else>空闲</span>
          </dd>
        </div>
      </dl>
    </li>
  </ul>
  <p v-else class="compact-empty" role="status">{{ busy ? '正在加载端口' : '暂无匹配的端口' }}</p>
</template>

<style scoped>
.port-select-all { align-items: center; min-block-size: 40px; margin-block-end: 8px; }
.port-card-title { display: flex; align-items: center; gap: 6px; min-inline-size: 0; }
.port-card-title .ant-checkbox-wrapper { display: inline-flex; align-items: center; min-block-size: 32px; padding-inline: 6px; }
</style>
