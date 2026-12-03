<script setup lang="ts">
import { message } from 'ant-design-vue'
import { computed, ref } from 'vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { dateTime } from '../api'
import type { DeviceLog } from './api'

const props = defineProps<{
  log: DeviceLog
  eventLabel: string
  levelLabel: string
  levelColor?: string
}>()
const emit = defineEmits<{ close: [] }>()
const rawDetails = ref<HTMLDetailsElement>()
const record = computed(() => JSON.stringify(props.log, null, 2))

async function copy() {
  try {
    await navigator.clipboard.writeText(record.value)
    message.success('已复制原始日志')
  } catch {
    if (rawDetails.value) rawDetails.value.open = true
    message.error('无法访问剪贴板，请选中文本手动复制')
  }
}
</script>

<template>
  <BusinessDrawer modal title="客户端日志详情" :width="580" @close="emit('close')">
    <template #summary>
      <strong class="device-log-title">{{ eventLabel }}</strong>
      <a-tag :color="levelColor">{{ levelLabel }}</a-tag>
    </template>
    <dl class="device-log-fields">
      <div v-if="log.event !== eventLabel"><dt>事件代码</dt><dd><code>{{ log.event }}</code></dd></div>
      <div><dt>上报时间</dt><dd>{{ dateTime(log.happened_at) }}</dd></div>
      <div><dt>客户端事件时间</dt><dd>{{ dateTime(log.occurred_at * 1000) }}</dd></div>
      <div><dt>客户端丢弃数</dt><dd>{{ log.dropped.toLocaleString('zh-CN') }}</dd></div>
      <div><dt>记录游标</dt><dd><code>{{ log.cursor }}</code></dd></div>
    </dl>
    <details ref="rawDetails" class="device-log-raw">
      <summary>原始记录</summary>
      <pre>{{ record }}</pre>
    </details>
    <template #footer>
      <a-button @click="copy">复制原始日志</a-button>
      <a-button type="primary" @click="emit('close')">关闭</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.device-log-title {
  display: block;
  margin-block-end: 8px;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.device-log-fields { display: grid; gap: 12px; margin: 0; }
.device-log-fields > div { display: grid; grid-template-columns: 8em minmax(0, 1fr); gap: 8px; }
.device-log-fields dt { color: var(--console-muted); }
.device-log-fields dd { margin: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
.device-log-raw { margin-block-start: 16px; }
.device-log-raw summary { cursor: pointer; }
.device-log-raw pre {
  margin: 8px 0 0;
  padding: 12px;
  border-radius: 6px;
  background: var(--console-surface-muted);
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
@media (max-width: 479px) {
  .device-log-fields > div { grid-template-columns: 1fr; gap: 3px; }
}
</style>
