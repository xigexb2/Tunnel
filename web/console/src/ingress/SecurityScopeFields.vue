<script setup lang="ts">
import { useId } from 'vue'
import { Switch } from 'ant-design-vue'

defineProps<{ disabled: boolean; mapping?: boolean }>()
const applyGlobal = defineModel<boolean>('applyGlobal', { required: true })
const applyClient = defineModel<boolean>('applyClient')
const prefix = 'security-scope-' + useId()
</script>

<template>
  <p class="security-layer-note">安全策略按全局、客户端、Endpoint、穿透业务四层组合执行。Endpoint 层由 Endpoint 资源页面维护，绑定到该 Endpoint 承载的公网入口。</p>
  <a-form-item label="应用全局安全组" :html-for="prefix + '-global'" extra="关闭后忽略普通全局安全组，强制全局安全组仍会生效。">
    <Switch :id="prefix + '-global'" v-model:checked="applyGlobal" aria-label="应用全局安全组"
      :disabled="disabled" checked-children="应用" un-checked-children="忽略" />
  </a-form-item>
  <a-form-item v-if="mapping" label="应用所属客户端安全组" :html-for="prefix + '-client'" extra="关闭后穿透业务不应用所属客户端的安全组规则。">
    <Switch :id="prefix + '-client'" v-model:checked="applyClient" aria-label="应用所属客户端安全组"
      :disabled="disabled" checked-children="应用" un-checked-children="忽略" />
  </a-form-item>
</template>

<style scoped>
.security-layer-note { margin: 0 0 8px; color: var(--console-muted); font-size: 12px; line-height: 1.5; }
</style>
