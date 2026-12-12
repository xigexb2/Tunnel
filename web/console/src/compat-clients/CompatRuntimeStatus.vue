<!--
  显示兼容客户端配置的应用进度和服务端监听状态。
  创建时间：2026-12-11T22:43:43+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { computed } from 'vue'
import type { FrpCompatSettings } from './api'

/** FRP 和中微子穿透的配置摘要使用同一组运行状态字段。 */
const props = defineProps<{
  settings: Pick<FrpCompatSettings, 'enabled' | 'revision' | 'runtime_revision' | 'running' | 'runtime_error' | 'shared_tcp'>
}>()

// 保存和监听应用分开完成，只用同一版本的结果确认当前设置已生效。
const status = computed(() => {
  const { enabled, revision, runtime_revision, running, runtime_error } = props.settings
  if (runtime_revision === null || runtime_revision < revision) {
    return { type: 'info', text: '已保存，等待应用', detail: undefined } as const
  }
  if (runtime_error) return { type: 'error', text: '监听应用失败', detail: runtime_error } as const
  if (running) return { type: 'success', text: '监听运行中', detail: undefined } as const
  if (!enabled) return { type: 'info', text: '监听已停用', detail: undefined } as const
  return { type: 'warning', text: '监听未启动', detail: undefined } as const
})
</script>

<template>
  <a-alert class="compat-runtime-status" :type="status.type" :message="status.text"
    :description="status.detail" show-icon role="status" />
  <p>共享 TCP 入口 <code>{{ settings.shared_tcp }}</code></p>
</template>

<style scoped>
.compat-runtime-status { inline-size: 100%; min-inline-size: 0; }
</style>
