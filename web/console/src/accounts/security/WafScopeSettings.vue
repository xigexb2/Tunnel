<script setup lang="ts">
import type { WafCatalog } from './waf-api'

defineProps<{ catalog: WafCatalog }>()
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
</template>

<style scoped>
.waf-switches { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; padding: 16px; border: 1px solid var(--console-border); border-radius: 8px; }
.waf-switches .ant-form-item { margin: 0; }
.switch-help { display: block; margin-top: 6px; color: var(--console-muted); font-size: 12px; }
@media (max-width: 760px) { .waf-switches { grid-template-columns: 1fr; } }
</style>

