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
  <div class="rotation-token-status">
    <a-alert v-if="stale" message="状态读取失败，以下为上次读取的结果。" type="warning" show-icon />
    <a-alert v-else-if="status.reload_state !== 'loaded'" message="网关继续使用上次成功加载的配置。"
      :description="status.previous_state === 'accepting' ? '旧口令仍按原截止时间过期。' : undefined" type="warning" show-icon />
    <dl class="rotation-facts compact-rotation-facts">
      <div><dt>模式</dt><dd>{{ status.mode === 'ring' ? '支持口令轮换' : '固定口令' }}</dd></div>
      <div><dt>加载状态</dt><dd><a-tag :color="reloadLabels[status.reload_state].color">{{ reloadLabels[status.reload_state].title }}</a-tag></dd></div>
      <div v-if="status.mode === 'ring'"><dt>当前版本</dt><dd><code>{{ status.revision ?? '—' }}</code></dd></div>
      <div><dt>最近加载</dt><dd>{{ rotationTime(status.loaded_at) }}</dd></div>
      <template v-if="status.mode === 'ring'">
        <div><dt>旧口令状态</dt><dd><a-tag :color="previousLabels[status.previous_state].color">{{ previousLabels[status.previous_state].title }}</a-tag></dd></div>
        <div v-if="status.previous_expires_at"><dt>旧口令截止时间</dt><dd>{{ rotationTime(status.previous_expires_at) }}</dd></div>
        <div><dt>旧口令通过</dt><dd>{{ formatCount.format(status.previous_accepted) }} 次</dd></div>
        <div><dt>旧口令过期拒绝</dt><dd>{{ formatCount.format(status.previous_expired_rejected) }} 次</dd></div>
      </template>
      <div><dt>其他口令拒绝（进程启动后）</dt><dd>{{ formatCount.format(status.other_rejected) }} 次</dd></div>
    </dl>
  </div>
</template>
