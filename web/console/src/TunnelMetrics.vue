<script setup lang="ts">
import type { Status } from './api'

defineProps<{ status: Status }>()

const number = (count: string) => BigInt(count).toLocaleString('zh-CN')
</script>

<template>
  <section class="metrics" aria-label="当前账号的运行统计">
    <a-statistic title="在线设备" :value="status.online" />
    <a-statistic title="上行流量" :value="number(status.upload)" suffix="B" />
    <a-statistic title="下行流量" :value="number(status.download)" suffix="B" />
    <template v-if="status.udp_active !== undefined && status.datagrams_up !== undefined && status.datagrams_down !== undefined">
      <a-statistic title="活跃 UDP 会话" :value="status.udp_active" />
      <a-statistic title="上行 UDP 数据报" :value="number(status.datagrams_up)" />
      <a-statistic title="下行 UDP 数据报" :value="number(status.datagrams_down)" />
    </template>
  </section>
</template>
