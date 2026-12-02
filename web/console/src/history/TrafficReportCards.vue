<script setup lang="ts">
import { dateTime, type ReportRow } from './api'

defineProps<{
  rows: ReportRow[]
  deviceLabels: ReadonlyMap<string, string>
  showDevice: boolean
  resourceLabel?: string
  timezone?: string
  direct: boolean
  formatCount: (value: string | null) => string
  reportingLabel: (row: ReportRow) => string
}>()
</script>

<template>
  <p v-if="!rows.length" class="compact-empty">当前范围暂无流量记录</p>
  <ul v-else class="compact-list" aria-label="流量记录">
    <li v-for="row in rows" :key="JSON.stringify([row.bucket, row.owner, row.device, row.resource])" class="compact-card">
      <header class="compact-card__header">
        <h3 class="compact-card__title">{{ dateTime(row.bucket, timezone) }}</h3>
        <a-tag>{{ row.owner }}</a-tag>
      </header>
      <dl class="compact-card__facts">
        <div v-if="showDevice"><dt>客户端</dt><dd>{{ deviceLabels.get(row.device) ?? row.device }}</dd></div>
        <div v-if="resourceLabel"><dt>{{ resourceLabel }}</dt><dd>{{ row.resource }}</dd></div>
        <div><dt>上行字节</dt><dd>{{ formatCount(row.bytes_up) }}</dd></div>
        <div><dt>下行字节</dt><dd>{{ formatCount(row.bytes_down) }}</dd></div>
        <template v-if="direct">
          <div><dt>未结算连接</dt><dd>{{ formatCount(row.unsettled ?? null) }}</dd></div>
          <div><dt>上报状态</dt><dd>{{ reportingLabel(row) }}</dd></div>
        </template>
        <template v-else>
          <div><dt>上行报文</dt><dd>{{ formatCount(row.datagrams_up) }}</dd></div>
          <div><dt>下行报文</dt><dd>{{ formatCount(row.datagrams_down) }}</dd></div>
        </template>
      </dl>
    </li>
  </ul>
</template>
