<script setup lang="ts">
import type { Client } from '../../api'
import { formatDuration } from '../../display/quantities'
import RecordTime from '../../lists/RecordTime.vue'
import { relayLabels } from '../mapping-fields'

defineProps<{ device: Client }>()
const features: Record<string, string> = {
  udp_session: 'UDP 会话', proxy_protocol: 'PROXY 协议', p2p: 'XTCP 直连', config_snapshot: '配置下发',
}
const metadataLabels: Record<string, string> = {
  client_version: '客户端版本', os: '操作系统', arch: 'CPU 架构', hostname: '主机名',
}
function featureName(key: string) {
  return Object.hasOwn(features, key) ? features[key] : '未知客户端功能'
}
</script>

<template>
  <section aria-label="客户端运行状态">
    <a-descriptions :column="1" size="small" bordered>
      <a-descriptions-item label="当前控制协议">{{ device.peer_generation ?? '—' }}</a-descriptions-item>
      <a-descriptions-item label="最近成功握手的协议">{{ device.last_peer_generation ?? '—' }}</a-descriptions-item>
      <a-descriptions-item label="最近成功握手时间">
        <RecordTime :seconds="device.last_connected_at == null ? null : device.last_connected_at / 1000" />
      </a-descriptions-item>
      <a-descriptions-item label="客户端心跳间隔">
        {{ formatDuration(device.control_heartbeat_secs == null ? null : device.control_heartbeat_secs * 1000) }}
      </a-descriptions-item>
      <a-descriptions-item label="证书指纹"><code class="runtime-value">{{ device.certificate || '—' }}</code></a-descriptions-item>
      <a-descriptions-item label="当前连接能力">
        <a-space v-if="device.capabilities" wrap>
          <a-tag v-for="(enabled, key) in device.capabilities" :key="key" :color="enabled ? 'green' : undefined">
            {{ featureName(key) }} {{ enabled ? '可用' : '不可用' }}
          </a-tag>
        </a-space>
        <span v-else>客户端暂未上报</span>
      </a-descriptions-item>
      <a-descriptions-item label="工作中继">
        {{ device.relay_protocols?.map(protocol => relayLabels[protocol]).join('、') || '—' }}
        <div v-if="device.default_relay_protocol">默认 {{ relayLabels[device.default_relay_protocol] }}</div>
      </a-descriptions-item>
      <a-descriptions-item v-if="Object.keys(device.profile?.feature_gates ?? {}).length" label="客户端功能开关">
        <a-space wrap>
          <a-tag v-for="(enabled, key) in device.profile?.feature_gates" :key="key">{{ featureName(key) }} {{ enabled ? '开启' : '关闭' }}</a-tag>
        </a-space>
      </a-descriptions-item>
      <a-descriptions-item v-if="Object.keys(device.profile?.metadata ?? {}).length" label="客户端附加信息">
        <dl class="runtime-meta">
          <template v-for="(value, key) in device.profile?.metadata" :key="key">
            <dt>{{ Object.hasOwn(metadataLabels, key) ? metadataLabels[key] : key }}</dt><dd>{{ value }}</dd>
          </template>
        </dl>
      </a-descriptions-item>
      <a-descriptions-item v-if="Object.keys(device.profile?.annotations ?? {}).length" label="客户端备注">
        <dl class="runtime-meta">
          <template v-for="(value, key) in device.profile?.annotations" :key="key"><dt>{{ key }}</dt><dd>{{ value }}</dd></template>
        </dl>
      </a-descriptions-item>
    </a-descriptions>
  </section>
</template>

<style scoped>
.runtime-value, .runtime-meta { overflow-wrap: anywhere; }
.runtime-meta { display: grid; grid-template-columns: minmax(0, auto) 1fr; gap: 4px 10px; margin: 0; }
.runtime-meta dd { margin: 0; color: var(--console-muted); }
</style>
