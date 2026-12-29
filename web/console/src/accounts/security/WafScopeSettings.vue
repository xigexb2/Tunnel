<script setup lang="ts">
import type { Client } from '../../api'
import type { WafCatalog } from './waf-api'

defineProps<{ catalog: WafCatalog; clients: Client[] }>()
</script>

<template>
  <div class="waf-switches">
    <a-form-item label="全局规则作用域">
      <a-switch v-model:checked="catalog.enabled" aria-label="全局规则作用域" />
      <span class="switch-help">默认关闭，仅作为全局规则是否并入已开启业务的开关</span>
    </a-form-item>
    <a-form-item label="系统管理 Web">
      <a-switch v-model:checked="catalog.management_enabled" aria-label="系统管理 Web" />
      <span class="switch-help">默认关闭，开启后检查 Tunnel 管理 TCP 页面和 API</span>
    </a-form-item>
    <a-form-item label="运行模式">
      <a-select v-model:value="catalog.mode" :options="[{ label: '阻断', value: 'Block' }, { label: '仅检测', value: 'Detect' }]" />
    </a-form-item>
    <a-form-item label="头部上限">
      <a-input-number v-model:value="catalog.limits.max_header_bytes" :min="1024" :max="1048576" :step="1024" :style="{ width: '100%' }" />
      <span class="switch-help">请求和响应头总计，单位为字节</span>
    </a-form-item>
    <a-form-item label="请求体上限">
      <a-input-number v-model:value="catalog.limits.max_body_bytes" :min="1" :max="67108864" :step="1048576" :style="{ width: '100%' }" />
      <span class="switch-help">请求和有限响应体，单位为字节</span>
    </a-form-item>
    <a-form-item label="处理超时">
      <a-input-number v-model:value="catalog.limits.request_timeout_ms" :min="100" :max="120000" :step="100" :style="{ width: '100%' }" />
      <span class="switch-help">WAF 单次事务总预算，单位为毫秒</span>
    </a-form-item>
  </div>
  <section class="client-switches" aria-label="客户端 WAF 开关">
    <h3>客户端 WAF 开关</h3>
    <p class="switch-help">单个穿透业务默认继承这里的开关。客户端和业务默认都是关闭状态。</p>
    <div class="client-switch-list">
      <div v-for="client in clients" :key="client.id" class="client-switch-row">
        <span>{{ client.label || client.id }}</span>
        <a-switch :checked="catalog.clients[client.id] ?? Boolean(catalog.legacy_route_fallback && catalog.enabled)"
          :aria-label="'客户端 WAF ' + client.label" @update:checked="catalog.clients[client.id] = $event === true" />
      </div>
    </div>
  </section>
</template>

<style scoped>
.waf-switches { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; padding: 16px; border: 1px solid var(--console-border); border-radius: 8px; }
.waf-switches .ant-form-item { margin: 0; }
.switch-help { display: block; margin-top: 6px; color: var(--console-muted); font-size: 12px; }
.client-switches { border: 1px solid var(--console-border); border-radius: 8px; padding: 16px; }
.client-switches h3 { margin: 0; font-size: 14px; }
.client-switch-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; margin-top: 10px; }
.client-switch-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px; background: var(--console-surface-muted); border-radius: 6px; }
@media (max-width: 760px) { .waf-switches { grid-template-columns: 1fr; } }
</style>

