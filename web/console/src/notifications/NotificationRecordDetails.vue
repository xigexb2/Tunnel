<script setup lang="ts">
import { computed } from 'vue'
import { Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { deliveryEventLabel, eventLabels, phaseLabels, severityOptions, when, type Alert, type Delivery } from './api'

const props = defineProps<{
  record: Alert | Delivery
  resourceLabel: (resource: string) => string
  statusColor: (status: string) => string
  resultLabels: Record<string, string>
  canRetry: boolean
  retryDisabled: boolean
}>()
const emit = defineEmits<{ close: []; retry: [delivery: Delivery] }>()
const delivery = computed(() => 'channel_id' in props.record ? props.record : undefined)
const alert = computed(() => 'severity' in props.record ? props.record : undefined)
const title = computed(() => delivery.value
  ? deliveryEventLabel(delivery.value)
  : eventLabels[props.record.event_type] ?? props.record.event_type,
)
const severity = computed(() => severityOptions.find(option => option.value === alert.value?.severity)?.label
  ?? alert.value?.severity)
</script>

<template>
  <BusinessDrawer modal :title="delivery ? '投递详情' : '告警详情'" :description="title" :width="640" @close="emit('close')">
    <template #summary>
      <div class="summary">
        <a-tag :color="statusColor(record.status)">{{ phaseLabels[record.status] ?? record.status }}</a-tag>
        <span v-if="delivery">{{ delivery.channel_name }}</span>
        <span v-else-if="alert">{{ severity }} · {{ resourceLabel(alert.resource) }}</span>
      </div>
    </template>
    <a-tabs>
      <a-tab-pane v-if="delivery" key="result" tab="投递结果">
        <dl class="facts">
          <div><dt>投递 ID</dt><dd>{{ delivery.id }}</dd></div>
          <div><dt>尝试次数</dt><dd>{{ delivery.attempts }} / {{ delivery.max_attempts }}</dd></div>
          <div><dt>执行耗时</dt><dd>{{ delivery.elapsed_ms != null ? delivery.elapsed_ms + ' 毫秒' : '—' }}</dd></div>
          <div><dt>结果摘要</dt><dd>{{ delivery.result_code ? resultLabels[delivery.result_code] ?? delivery.result_code : '—' }}</dd></div>
          <div v-if="delivery.result_code && resultLabels[delivery.result_code]"><dt>结果代码</dt><dd><code>{{ delivery.result_code }}</code></dd></div>
        </dl>
      </a-tab-pane>
      <a-tab-pane v-if="delivery" key="time" tab="时间记录">
        <dl class="facts">
          <div><dt>入队时间</dt><dd>{{ when(delivery.created_at) }}</dd></div>
          <div><dt>结束时间</dt><dd>{{ when(delivery.finished_at ?? 0) }}</dd></div>
          <div v-if="delivery.status === 'retry_wait'"><dt>下次尝试</dt><dd>{{ when(delivery.next_at) }}</dd></div>
        </dl>
      </a-tab-pane>
      <a-tab-pane v-if="alert" key="alert" tab="告警记录">
        <dl class="facts">
          <div><dt>告警 ID</dt><dd>{{ alert.id }}</dd></div>
          <div><dt>最近变化</dt><dd>{{ when(alert.changed_at) }}</dd></div>
          <div><dt>抑制次数</dt><dd>{{ alert.suppressed }}</dd></div>
        </dl>
      </a-tab-pane>
    </a-tabs>
    <template #footer>
      <a-button @click="emit('close')">关闭</a-button>
      <a-button v-if="delivery && canRetry && ['failed', 'uncertain'].includes(delivery.status)"
        type="primary" :disabled="retryDisabled" @click="emit('retry', delivery)">重发</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.summary { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.facts {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(200px, 100%), 1fr));
  gap: 12px;
}
.facts dt { color: var(--console-muted); }
.facts dd { margin: 4px 0 0; overflow-wrap: anywhere; }
</style>
