<script setup lang="ts">
import { computed } from 'vue'
import type { MqttRelay } from './api'

const props = defineProps<{ relay: MqttRelay }>()

const formatter = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'short', timeStyle: 'medium', hour12: false })
const stages: Record<string, string> = {
  broker_connection: '连接 Broker',
  bootstrap_subscription: '引导主题订阅',
  waiting_for_peer: '等待设备接入',
  device_tls: '设备 TLS 握手',
  device_authorization: '设备授权',
  session_topics: '会话主题切换',
  control_handshake: '控制流协商',
  disconnected: '控制连接断开',
}

const status = computed(() => {
  const { enabled, activity } = props.relay
  if (!enabled) return { label: '已停用' }
  if (!activity) return { label: '暂无运行数据' }
  if (activity.online_devices > 0) return { label: `${activity.online_devices} 台在线`, color: 'success' }
  if (activity.retrying_devices > 0) return { label: '重试中', color: 'warning' }
  if (activity.connecting_devices > 0) return { label: '正在连接', color: 'processing' }
  if (activity.waiting_devices > 0) return { label: '等待设备接入' }
  return { label: '暂无接入任务' }
})

const details = computed(() => {
  const activity = props.relay.activity
  if (!props.relay.enabled || !activity) return []
  return [
    activity.waiting_devices > 0 && `${activity.waiting_devices} 台等待接入`,
    activity.connecting_devices > 0 && `${activity.connecting_devices} 台正在连接`,
    activity.retrying_devices > 0 && `${activity.retrying_devices} 台重试`,
  ].filter(Boolean)
})

function time(seconds: number) {
  return formatter.format(seconds * 1000)
}

function stageName(stage: string) {
  return Object.hasOwn(stages, stage) ? stages[stage] : '未知阶段'
}
</script>

<template>
  <div class="relay-activity">
    <div class="relay-activity-state">
      <a-tag :color="status.color">{{ status.label }}</a-tag>
      <span v-if="details.length" class="relay-activity-meta">{{ details.join(' · ') }}</span>
    </div>
    <template v-if="relay.enabled && relay.activity">
      <div v-if="relay.activity.last_connected_at !== null" class="relay-activity-meta">
        最近连接成功 {{ time(relay.activity.last_connected_at) }}
      </div>
      <div v-if="relay.activity.last_failure" class="relay-activity-meta">
        最近异常 {{ stageName(relay.activity.last_failure.stage) }} · {{ time(relay.activity.last_failure.at) }}
      </div>
      <div v-if="relay.activity.observed_at !== null" class="relay-activity-meta">
        状态更新 {{ time(relay.activity.observed_at) }}
      </div>
    </template>
  </div>
</template>

<style scoped>
.relay-activity { display: grid; gap: 3px; padding-block: 4px; }
.relay-activity-state { display: flex; align-items: center; flex-wrap: wrap; gap: 4px; }
.relay-activity-meta { color: var(--console-muted); font-size: 12px; line-height: 1.5; }
</style>
