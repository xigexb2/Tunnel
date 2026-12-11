<!--
  兼容客户端的系统设置页面，提供 FRP 和中微子穿透配置标签页。
  创建时间：2026-12-11T22:28:45+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { defineAsyncComponent, ref, useId, watchEffect } from 'vue'
import { TabPane, Tabs } from 'ant-design-vue'

// 首次访问时加载对应配置页，切换标签时保留尚未提交的编辑内容。
const FrpCompatTab = defineAsyncComponent(() => import('./FrpCompatTab.vue'))
const NeutrinoSettings = defineAsyncComponent(() => import('./NeutrinoSettings.vue'))
const id = useId()
const keys = ['frp', 'neutrino']
const active = ref(keys[0])

/** 标签组只保留一个 Tab 键停靠点，方向键切换并聚焦对应页签。 */
watchEffect(() => {
  const selected = active.value
  for (const key of keys) {
    const tab = document.getElementById(`${id}-tab-${key}`)
    if (tab) tab.tabIndex = key === selected ? 0 : -1
  }
}, { flush: 'post' })

/** 补齐组件库水平标签的方向键和首尾键操作。 */
function moveTab(event: KeyboardEvent) {
  const target = event.target
  if (!(target instanceof HTMLElement) || event.isComposing || event.altKey || event.ctrlKey || event.metaKey) return
  const position = keys.findIndex(key => target.id === `${id}-tab-${key}`)
  if (position === -1) return
  const last = keys.length - 1
  const choices: Record<string, number> = {
    ArrowLeft: position === 0 ? last : position - 1,
    ArrowRight: position === last ? 0 : position + 1,
    Home: 0,
    End: last,
  }
  const next = choices[event.key]
  if (typeof next !== 'number') return
  event.preventDefault()
  active.value = keys[next]
  document.getElementById(`${id}-tab-${keys[next]}`)?.focus()
}
</script>

<template>
  <Tabs :id="id" v-model:active-key="active" class="compat-client-tabs" @keydown="moveTab">
    <TabPane key="frp" tab="FRP">
      <FrpCompatTab />
    </TabPane>
    <TabPane key="neutrino" tab="中微子穿透">
      <NeutrinoSettings />
    </TabPane>
  </Tabs>
</template>

<style scoped>
.compat-client-tabs :deep(.ant-tabs-tab-btn) { color: var(--console-muted); }
.compat-client-tabs :deep(.ant-tabs-tab:hover .ant-tabs-tab-btn) { color: var(--console-text); }
.compat-client-tabs :deep(.ant-tabs-tab-active .ant-tabs-tab-btn) { color: var(--console-accent-text, var(--console-link)); }
</style>
