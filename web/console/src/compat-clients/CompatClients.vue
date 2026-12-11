<!--
  兼容客户端的系统设置页面，提供 FRP 和中微子穿透配置标签页。
  创建时间：2026-12-11T22:28:45+08:00
  版本：0.0.1
  作者：xigexb
-->
<script setup lang="ts">
import { defineAsyncComponent } from 'vue'
import { TabPane, Tabs } from 'ant-design-vue'

// 首次访问时加载对应配置页，切换标签时保留尚未提交的编辑内容。
const FrpCompatTab = defineAsyncComponent(() => import('./FrpCompatTab.vue'))
const NeutrinoSettings = defineAsyncComponent(() => import('./NeutrinoSettings.vue'))
</script>

<template>
  <Tabs default-active-key="frp" class="compat-client-tabs">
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
