<script setup lang="ts">
import { computed } from 'vue'
import type { Status } from './api'
import MetricTile from './overview/MetricTile.vue'

const props = defineProps<{ status: Status }>()

const number = (count: string) => BigInt(count).toLocaleString('zh-CN')
const byteUnits = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB']
const byteNumber = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 2 })
function transfer(count: string) {
  const bytes = BigInt(count)
  let scale = 1n
  let index = 0
  while (index < byteUnits.length - 1 && bytes >= scale * 1024n) {
    scale *= 1024n
    index++
  }
  // 按整数舍入后再转为小数，完整字节数另行保留。
  const hundredths = (bytes * 100n + scale / 2n) / scale
  return { value: byteNumber.format(Number(hundredths) / 100), unit: byteUnits[index], exact: number(count) + ' B' }
}
const upload = computed(() => transfer(props.status.upload))
const download = computed(() => transfer(props.status.download))
</script>

<template>
  <section class="metrics tunnel-metrics" aria-label="运行指标">
    <MetricTile label="在线设备" :value="status.online" icon="devices" tone="blue" />
    <slot name="after-online" />
    <MetricTile label="入流量 · 上行" :value="upload.value" :unit="upload.unit" :title="upload.exact" icon="up" tone="violet" />
    <MetricTile label="出流量 · 下行" :value="download.value" :unit="download.unit" :title="download.exact" icon="down" tone="teal" />
    <slot />
    <template v-if="status.udp_active !== undefined && status.datagrams_up !== undefined && status.datagrams_down !== undefined">
      <MetricTile label="活跃 UDP 会话" :value="status.udp_active" icon="activity" tone="violet" />
      <MetricTile label="入 UDP 数据报" :value="number(status.datagrams_up)" icon="package" tone="blue" />
      <MetricTile label="出 UDP 数据报" :value="number(status.datagrams_down)" icon="package" tone="teal" />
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
