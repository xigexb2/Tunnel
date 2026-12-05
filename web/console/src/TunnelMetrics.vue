<script setup lang="ts">
import { computed } from 'vue'
import type { Status } from './api'
import { byteParts, formatCount } from './display/quantities'
import MetricTile from './overview/MetricTile.vue'

const props = defineProps<{ status: Status }>()

function transfer(count: string) {
  const display = byteParts(count)
  return { ...display, exact: display.unit ? formatCount(count) + ' B' : undefined }
}
const upload = computed(() => transfer(props.status.upload))
const download = computed(() => transfer(props.status.download))
</script>

<template>
  <section class="metrics tunnel-metrics" aria-label="运行指标">
    <MetricTile label="在线客户端" :value="status.online" icon="devices" />
    <slot name="after-online" />
    <MetricTile label="入流量 · 上行" :value="upload.value" :unit="upload.unit" :title="upload.exact" icon="up" tone="incoming" />
    <MetricTile label="出流量 · 下行" :value="download.value" :unit="download.unit" :title="download.exact" icon="down" tone="outgoing" />
    <slot />
    <template v-if="status.udp_active !== undefined && status.datagrams_up !== undefined && status.datagrams_down !== undefined">
      <MetricTile label="活跃 UDP 会话" :value="status.udp_active" icon="activity" />
      <MetricTile label="入 UDP 数据报" :value="formatCount(status.datagrams_up)" icon="package" tone="incoming" />
      <MetricTile label="出 UDP 数据报" :value="formatCount(status.datagrams_down)" icon="package" tone="outgoing" />
    </template>
  </section>
</template>

<style scoped>
.metrics.tunnel-metrics { gap: 12px; }
@container (min-width: 840px) {
  .metrics.tunnel-metrics { grid-template-columns: repeat(4, minmax(0, 1fr)); }
}
@container (max-width: 420px) {
  .metrics.tunnel-metrics { gap: 8px; }
}
</style>
