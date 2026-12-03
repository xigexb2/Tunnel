<script setup lang="ts">
import { rotationTime, type TransportTokenStatus } from './api'

defineProps<{ status: TransportTokenStatus; stale: boolean }>()

const reloadLabels = {
  loaded: { title: '已加载', color: 'success' },
  invalid: { title: '配置校验失败', color: 'warning' },
  unreadable: { title: '配置无法读取', color: 'warning' },
} satisfies Record<TransportTokenStatus['reload_state'], { title: string; color: string }>

const previousLabels = {
  absent: { title: '无旧口令', color: 'default' },
  accepting: { title: '仍接受旧口令', color: 'warning' },
  expired: { title: '旧口令已过期', color: 'default' },
} satisfies Record<TransportTokenStatus['previous_state'], { title: string; color: string }>

const formatCount = new Intl.NumberFormat('zh-CN')
</script>

<template>
  <section class="table-panel" aria-labelledby="transport-token-heading">
    <h2 id="transport-token-heading">通信口令</h2>
    <a-alert v-if="stale" message="状态读取失败，以下为上次读取的结果。" type="warning" show-icon />
    <a-alert v-else-if="status.reload_state !== 'loaded'" message="网关继续使用上次成功加载的配置。"
      :description="status.previous_state === 'accepting' ? '旧口令仍按原截止时间过期。' : undefined" type="warning" show-icon />
    <a-descriptions :column="{ xs: 1, sm: 2 }" size="small" bordered>
      <a-descriptions-item label="模式">{{ status.mode === 'ring' ? '口令环' : '固定口令' }}</a-descriptions-item>
      <a-descriptions-item label="配置加载状态">
        <a-tag :color="reloadLabels[status.reload_state].color">{{ reloadLabels[status.reload_state].title }}</a-tag>
      </a-descriptions-item>
      <a-descriptions-item v-if="status.mode === 'ring'" label="当前版本"><code>{{ status.revision ?? '—' }}</code></a-descriptions-item>
      <a-descriptions-item label="成功加载时间（北京时间）">{{ rotationTime(status.loaded_at) }}</a-descriptions-item>
      <template v-if="status.mode === 'ring'">
        <a-descriptions-item label="旧口令状态">
          <a-tag :color="previousLabels[status.previous_state].color">{{ previousLabels[status.previous_state].title }}</a-tag>
        </a-descriptions-item>
        <a-descriptions-item label="旧口令截止时间（北京时间）">{{ rotationTime(status.previous_expires_at) }}</a-descriptions-item>
        <a-descriptions-item label="旧口令通过">{{ formatCount.format(status.previous_accepted) }} 次</a-descriptions-item>
        <a-descriptions-item label="旧口令过期拒绝">{{ formatCount.format(status.previous_expired_rejected) }} 次</a-descriptions-item>
      </template>
      <a-descriptions-item label="其他口令拒绝">{{ formatCount.format(status.other_rejected) }} 次</a-descriptions-item>
    </a-descriptions>
    <p class="counter-scope">认证次数自网关进程启动起累计。</p>
  </section>
</template>

<style scoped>
h2 { margin: 0 0 12px; font-size: 16px; }
.ant-alert { margin-bottom: 12px; }
.counter-scope { margin: 8px 0 0; color: var(--console-muted); }
</style>
