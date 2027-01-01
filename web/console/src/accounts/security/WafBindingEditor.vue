<script setup lang="ts">
import { computed, ref } from 'vue'
import { Switch, message } from 'ant-design-vue'
import type { Client } from '../../api'
import { scopeKey, scopeLabel, type WafBinding, type WafCatalog, type WafEndpointOption, type WafRouteOption, type WafScope } from './waf-api'

const props = defineProps<{
  catalog: WafCatalog
  ruleId: string
  clients: Client[]
  endpoints: WafEndpointOption[]
  routes: WafRouteOption[]
}>()
const kind = ref<WafScope['kind']>('global')
const target = ref<string>()
const scopes = [
  { label: '全局', value: 'global' },
  { label: '系统管理 Web', value: 'management' },
  { label: '客户端', value: 'client' },
  { label: 'Endpoint', value: 'endpoint' },
  { label: '穿透业务', value: 'mapping' },
]
const needsTarget = computed(() => kind.value === 'client' || kind.value === 'endpoint' || kind.value === 'mapping')
const targets = computed(() => kind.value === 'client'
  ? props.clients.map(client => ({ label: client.label, value: client.id }))
  : kind.value === 'endpoint'
    ? props.endpoints.filter(endpoint => endpoint.enabled).map(endpoint => ({ label: endpoint.name, value: endpoint.id }))
    : props.routes.filter(route => route.kind === 'http').map(route => ({ label: route.label, value: route.id })))
const bindings = computed(() => props.catalog.bindings.filter(item => item.rule_id === props.ruleId))

function addBinding() {
  const { catalog, ruleId } = props
  const selected = kind.value
  let scope: WafScope
  if (selected === 'client' || selected === 'endpoint' || selected === 'mapping') {
    if (!target.value || !targets.value.some(item => item.value === target.value)) {
      message.warning(selected === 'client' ? '请选择要关联的客户端' : selected === 'endpoint' ? '请选择要关联的 Endpoint' : '请选择要关联的穿透业务')
      return
    }
    scope = { kind: selected, target: target.value }
  } else {
    scope = { kind: selected }
  }
  if (bindings.value.some(item => scopeKey(item.scope) === scopeKey(scope))) {
    message.info('该作用域已关联，请在下方调整开关')
    return
  }
  if (catalog.bindings.length >= 4096) {
    message.warning('规则关联已达到 4096 条上限')
    return
  }
  catalog.bindings.push({ rule_id: ruleId, scope, enabled: true })
  message.success('已添加到草稿，请保存规则库')
}

function removeBinding(binding: WafBinding) {
  props.catalog.bindings = props.catalog.bindings.filter(item => item !== binding)
  message.info('已从草稿移除，请保存规则库')
}
</script>

<template>
  <section class="binding-editor">
    <h3>关联作用域</h3>
    <div class="binding-form">
      <a-select v-model:value="kind" aria-label="作用域类型" :options="scopes" @change="target = undefined" />
      <a-select v-if="needsTarget" v-model:value="target" :options="targets" placeholder="选择目标"
        aria-label="作用域目标" show-search option-filter-prop="label" />
      <a-button @click="addBinding">关联</a-button>
    </div>
    <p>保存规则库后关联才会生效。关联不会启用 WAF。请在「客户端详情 → 管理」中设置客户端 WAF。</p>
    <ul>
      <li v-for="binding in bindings" :key="scopeKey(binding.scope)">
        <span>{{ scopeLabel(binding.scope, clients, routes) }}</span>
        <Switch v-model:checked="binding.enabled" :aria-label="'启用关联 ' + scopeLabel(binding.scope, clients, routes)" />
        <a-button type="link" danger size="small" @click="removeBinding(binding)">移除</a-button>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.binding-editor { border-top: 1px solid var(--console-border); padding-top: 12px; }
.binding-editor h3 { margin: 0 0 8px; font-size: 14px; }
.binding-editor p { margin: 8px 0; color: var(--console-muted); font-size: 12px; }
.binding-form { display: grid; grid-template-columns: 180px minmax(0, 1fr) auto; gap: 8px; }
.binding-editor ul { display: grid; gap: 6px; margin: 10px 0 0; padding: 0; list-style: none; }
.binding-editor li { display: flex; align-items: center; gap: 8px; }
.binding-editor li span { flex: 1; overflow-wrap: anywhere; }
@media (max-width: 760px) { .binding-form { grid-template-columns: 1fr; } }
</style>
