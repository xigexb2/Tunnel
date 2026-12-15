<script setup lang="ts">
import { computed } from 'vue'
import type { Client } from '../api'
import { formatBytes, formatNumber } from '../display/quantities'
import RecordTime from '../lists/RecordTime.vue'

const props = defineProps<{ sample?: Client['resources']; details?: boolean }>()
const deployment = { native: '原生部署', container: '容器部署', unknown: '部署方式未知' }
const scope = { host: '主机', cgroup: '容器配额', unknown: '统计范围未知' }

function percentage(value: number | null | undefined) {
  if (value == null || !Number.isFinite(value) || value < 0 || value > 100) return '未知'
  if (value > 0 && value < 0.1) return '<0.1%'
  if (value > 99.9 && value < 100) return '>99.9%'
  return formatNumber(value, 1) + '%'
}

function capacity(used?: number | null, total?: number | null) {
  if (used == null || total == null || total <= 0 || used < 0 || used > total) return {}
  return { percent: used / total * 100, amount: formatBytes(used) + ' / ' + formatBytes(total) }
}

const metrics = computed(() => {
  const sample = props.sample
  return [
    {
      label: 'CPU', percent: sample?.cpu_percent,
      amount: sample?.cpu_cores ? formatNumber(sample.cpu_cores, 3) + ' 核' : '核数未知',
      scope: scope[sample?.cpu_scope ?? 'unknown'],
    },
    {
      label: '内存', ...capacity(sample?.memory_used_bytes, sample?.memory_total_bytes),
      scope: scope[sample?.memory_scope ?? 'unknown'],
    },
    {
      label: '磁盘', ...capacity(sample?.disk_used_bytes, sample?.disk_total_bytes),
      scope: '工作目录所在文件系统',
    },
  ]
})

// 容器的 CPU 与内存可能只有一项受限，分别注明回退到主机的指标。
const hostMetrics = computed(() => {
  const sample = props.sample
  if (sample?.deployment !== 'container') return ''
  return [sample.cpu_scope === 'host' && 'CPU', sample.memory_scope === 'host' && '内存']
    .filter(Boolean).join('、')
})
</script>

<template>
  <section v-if="details" class="client-resources" aria-label="系统资源">
    <div class="resource-heading">
      <strong>系统资源</strong>
      <template v-if="sample">
        <span>{{ deployment[sample.deployment] }}</span>
        <span>最近上报 <RecordTime :seconds="sample.received_at_ms / 1000" /></span>
      </template>
      <span v-else>资源使用率未知，客户端离线或暂无有效上报</span>
    </div>
    <div v-if="sample" class="resource-metrics">
      <div v-for="item in metrics" :key="item.label" class="resource-metric">
        <div class="resource-label">
          <span>{{ item.label }}</span>
          <strong>{{ percentage(item.percent) }}</strong>
        </div>
        <div class="resource-track" aria-hidden="true">
          <span v-if="item.percent != null" :style="{ width: item.percent + '%' }" />
        </div>
        <div>{{ item.amount || '容量未知' }}</div>
        <div class="resource-scope">{{ item.scope }}</div>
      </div>
    </div>
    <p v-if="hostMetrics">未获取到 {{ hostMetrics }} 的容器配额，使用率按容器可见的主机资源计算。</p>
  </section>
  <div v-else class="resource-summary">
    <span v-for="item in metrics" :key="item.label">{{ item.label }} <b>{{ percentage(item.percent) }}</b></span>
  </div>
</template>

<style scoped>
.resource-summary, .client-resources { font-variant-numeric: tabular-nums; }
.resource-summary, .resource-heading { display: flex; flex-wrap: wrap; gap: 2px 12px; align-items: baseline; }
.resource-summary, .resource-heading span, .resource-scope, p { font-size: 12px; color: var(--console-muted); }
.resource-summary span { white-space: nowrap; }
.resource-summary b { font-weight: 500; color: var(--console-text); }
.client-resources { margin-block-end: 16px; }
.resource-heading span:last-child { margin-inline-start: auto; }
.resource-metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 180px), 1fr)); gap: 10px; margin-top: 8px; }
.resource-metric { padding: 10px 12px; background: var(--console-surface-muted); border-radius: 8px; }
.resource-label { display: flex; justify-content: space-between; align-items: baseline; }
.resource-label strong { font-size: 17px; }
.resource-track { height: 5px; margin-block: 6px 8px; border-radius: 3px; background: var(--console-border); }
.resource-track span { display: block; height: 100%; border-radius: inherit; background: var(--console-accent); }
p { margin: 8px 0 0; }
@media (max-width: 767px) {
  .resource-summary { margin-block-start: 4px; gap: 2px 8px; line-height: 1.5; }
  .resource-heading span:last-child { margin-inline-start: 0; }
}
</style>
