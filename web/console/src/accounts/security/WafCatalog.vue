<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, consoleSessionSignal } from '../../api'
import type { PublicRouteInfo } from '../../ingress/public-api'
import {
  getWafCatalog,
  getWafClients,
  getWafRoutes,
  scopeKey,
  scopeLabel,
  updateWafCatalog,
  type WafBinding,
  type WafCatalog,
  type WafRule,
  type WafScope,
} from './waf-api'

const busy = ref(false)
const saving = ref(false)
const error = ref('')
const catalog = ref<WafCatalog>()
const clients = ref<import('../../api').Client[]>([])
const routes = ref<PublicRouteInfo[]>([])
const selectedRule = ref('')
const selectedScope = ref('global')
const selectedTarget = ref('')
const draftText = ref('')

const ruleOptions = computed(() => catalog.value?.rules.map(rule => ({ label: `${rule.name}（${rule.id}）`, value: rule.id })) ?? [])
const scopeOptions = computed(() => [
  { label: '全局', value: 'global' },
  { label: '系统管理 Web', value: 'management' },
  { label: '客户端', value: 'client' },
  { label: '穿透业务', value: 'mapping' },
])
const targetOptions = computed(() => {
  if (selectedScope.value === 'client') return clients.value.map(client => ({ label: client.label, value: client.id }))
  if (selectedScope.value === 'mapping') {
    return routes.value
      .filter(item => item.route.config.kind === 'http')
      .map(item => ({ label: item.route.config.label, value: item.route.id }))
  }
  return []
})

async function load() {
  busy.value = true
  error.value = ''
  try {
    const [saved, clientRows, routeSnapshot] = await Promise.all([
      getWafCatalog(consoleSessionSignal()), getWafClients(consoleSessionSignal()), getWafRoutes(consoleSessionSignal()),
    ])
    catalog.value = saved
    clients.value = clientRows.filter(client => client.id !== 'server')
    routes.value = routeSnapshot.routes
    selectedRule.value = saved.rules[0]?.id ?? ''
    draftText.value = saved.rules[0]?.seclang ?? ''
  } catch (reason) {
    error.value = reason instanceof ApiError ? reason.message : '读取 WAF 规则库失败'
  } finally {
    busy.value = false
  }
}

function addRule() {
  if (!catalog.value || catalog.value.rules.length >= 512) return
  saveDraftText()
  const id = `rule-${Date.now()}`
  const rule: WafRule = { id, name: '新 WAF 规则', enabled: true, seclang: '' }
  catalog.value.rules.push(rule)
  selectedRule.value = id
  draftText.value = ''
}

function removeRule(id: string) {
  if (!catalog.value) return
  catalog.value.rules = catalog.value.rules.filter(rule => rule.id !== id)
  catalog.value.bindings = catalog.value.bindings.filter(binding => binding.rule_id !== id)
  if (selectedRule.value === id) {
    selectedRule.value = catalog.value.rules[0]?.id ?? ''
    draftText.value = catalog.value.rules[0]?.seclang ?? ''
  }
}

function chooseRule(id: string) {
  if (!catalog.value) return
  saveDraftText()
  selectedRule.value = id
  draftText.value = catalog.value.rules.find(rule => rule.id === id)?.seclang ?? ''
}

function saveDraftText() {
  const rule = catalog.value?.rules.find(item => item.id === selectedRule.value)
  if (rule) rule.seclang = draftText.value
}

function setRuleName(name: string) {
  const rule = catalog.value?.rules.find(item => item.id === selectedRule.value)
  if (rule) rule.name = name
}

function setRuleEnabled(enabled: boolean) {
  const rule = catalog.value?.rules.find(item => item.id === selectedRule.value)
  if (rule) rule.enabled = enabled
}

function setClientEnabled(id: string, enabled: boolean) {
  if (catalog.value) catalog.value.clients[id] = enabled
}

function selectedBinding(scope: WafScope): WafBinding | undefined {
  return catalog.value?.bindings.find(binding => binding.rule_id === selectedRule.value && scopeKey(binding.scope) === scopeKey(scope))
}

function addBinding() {
  if (!catalog.value || !selectedRule.value) return
  if ((selectedScope.value === 'client' || selectedScope.value === 'mapping') && !selectedTarget.value) return
  const scope = (selectedScope.value === 'client' || selectedScope.value === 'mapping')
    ? { kind: selectedScope.value, target: selectedTarget.value } as WafScope
    : { kind: selectedScope.value } as WafScope
  if (selectedBinding(scope)) return
  catalog.value.bindings.push({ rule_id: selectedRule.value, scope, enabled: true })
}

function removeBinding(binding: WafBinding) {
  if (!catalog.value) return
  catalog.value.bindings = catalog.value.bindings.filter(item => item !== binding)
}

function bindingLabel(binding: WafBinding) {
  return scopeLabel(binding.scope, clients.value, routes.value)
}

async function save() {
  if (!catalog.value) return
  saveDraftText()
  saving.value = true
  error.value = ''
  try {
    catalog.value = await updateWafCatalog(catalog.value, consoleSessionSignal())
    message.success('WAF 规则库已保存')
  } catch (reason) {
    error.value = reason instanceof ApiError ? reason.message : '保存 WAF 规则库失败'
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<template>
  <section class="waf-catalog" aria-label="WAF 规则库">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <a-spin :spinning="busy">
      <template v-if="catalog">
        <div class="waf-switches">
          <a-form-item label="全局规则作用域">
            <a-switch v-model:checked="catalog.enabled" />
            <span class="switch-help">默认关闭，仅作为全局规则是否并入已开启业务的开关</span>
          </a-form-item>
          <a-form-item label="系统管理 Web">
            <a-switch v-model:checked="catalog.management_enabled" />
            <span class="switch-help">默认关闭，开启后检查 Tunnel 管理 TCP 页面和 API</span>
          </a-form-item>
          <a-form-item label="运行模式">
            <a-select v-model:value="catalog.mode" :options="[{ label: '阻断', value: 'Block' }, { label: '仅检测', value: 'Detect' }]" />
          </a-form-item>
        </div>
        <section class="client-switches" aria-label="客户端 WAF 开关">
          <h3>客户端 WAF 开关</h3>
          <p class="switch-help">单个穿透业务默认继承这里的开关。客户端和业务默认都是关闭状态。</p>
          <div class="client-switch-list">
            <div v-for="client in clients" :key="client.id" class="client-switch-row">
              <span>{{ client.label || client.id }}</span>
              <a-switch :checked="catalog.clients[client.id] === true"
                @update:checked="setClientEnabled(client.id, $event)" />
            </div>
          </div>
        </section>
        <div class="waf-toolbar">
          <a-button type="primary" @click="addRule">新增规则</a-button>
          <a-button :loading="saving" @click="save">保存规则库</a-button>
        </div>
        <div class="waf-grid">
          <aside class="rule-list" aria-label="规则列表">
            <button v-for="rule in catalog.rules" :key="rule.id" type="button" :class="{ active: rule.id === selectedRule }"
              @click="chooseRule(rule.id)">
              <span>{{ rule.name || rule.id }}</span><small>{{ rule.enabled ? '启用' : '停用' }}</small>
            </button>
            <a-empty v-if="!catalog.rules.length" description="暂无规则" />
          </aside>
          <div class="rule-editor">
            <template v-if="catalog.rules.find(rule => rule.id === selectedRule)">
              <div class="rule-editor-head">
                <a-input :value="catalog.rules.find(rule => rule.id === selectedRule)?.name" aria-label="规则名称"
                  @update:value="setRuleName" />
                <a-switch :checked="catalog.rules.find(rule => rule.id === selectedRule)?.enabled" checked-children="启用"
                  un-checked-children="停用" @update:checked="setRuleEnabled" />
                <a-button danger @click="removeRule(selectedRule)">删除规则</a-button>
              </div>
              <a-textarea v-model:value="draftText" :rows="12" spellcheck="false" aria-label="SecLang 规则文本"
                placeholder="输入完整 OWASP ModSecurity SecLang 规则" />
              <p class="editor-help">规则会在保存前由服务端 Rust WAF 引擎编译校验。保存失败时继续使用旧规则。</p>
              <div class="binding-editor">
                <h3>关联作用域</h3>
                <div class="binding-form">
                  <a-select v-model:value="selectedScope" :options="scopeOptions" />
                  <a-select v-if="selectedScope === 'client' || selectedScope === 'mapping'" v-model:value="selectedTarget"
                    :options="targetOptions" placeholder="选择目标" show-search />
                  <a-button @click="addBinding">关联</a-button>
                </div>
                <ul>
                  <li v-for="binding in catalog.bindings.filter(item => item.rule_id === selectedRule)" :key="scopeKey(binding.scope)">
                    <span>{{ bindingLabel(binding) }}</span>
                    <a-switch v-model:checked="binding.enabled" size="small" />
                    <a-button type="link" danger size="small" @click="removeBinding(binding)">移除</a-button>
                  </li>
                </ul>
              </div>
            </template>
            <a-empty v-else description="选择或新增一条规则" />
          </div>
        </div>
      </template>
    </a-spin>
  </section>
</template>

<style scoped>
.waf-catalog { display: grid; gap: 16px; }
.waf-switches { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; padding: 16px; border: 1px solid var(--console-border); border-radius: 8px; }
.waf-switches .ant-form-item { margin: 0; }
.switch-help, .editor-help { display: block; margin-top: 6px; color: var(--console-muted); font-size: 12px; }
.waf-toolbar { display: flex; gap: 8px; }
.client-switches { border: 1px solid var(--console-border); border-radius: 8px; padding: 16px; }
.client-switches h3 { margin: 0; font-size: 14px; }
.client-switch-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; margin-top: 10px; }
.client-switch-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px; background: var(--console-surface-muted); border-radius: 6px; }
.waf-grid { display: grid; grid-template-columns: minmax(180px, 0.3fr) minmax(0, 1fr); gap: 16px; }
.rule-list, .rule-editor { border: 1px solid var(--console-border); border-radius: 8px; padding: 12px; min-width: 0; }
.rule-list { display: grid; align-content: start; gap: 4px; }
.rule-list button { display: flex; justify-content: space-between; gap: 8px; border: 0; border-radius: 6px; background: transparent; padding: 9px; text-align: left; color: inherit; cursor: pointer; }
.rule-list button.active { background: var(--console-accent-soft); color: var(--console-accent); }
.rule-list small { color: var(--console-muted); white-space: nowrap; }
.rule-editor { display: grid; gap: 12px; }
.rule-editor-head { display: grid; grid-template-columns: minmax(0, 1fr) auto auto; gap: 8px; align-items: center; }
.binding-editor { border-top: 1px solid var(--console-border); padding-top: 12px; }
.binding-editor h3 { margin: 0 0 8px; font-size: 14px; }
.binding-form { display: grid; grid-template-columns: 180px minmax(0, 1fr) auto; gap: 8px; }
.binding-editor ul { display: grid; gap: 6px; margin: 10px 0 0; padding: 0; list-style: none; }
.binding-editor li { display: flex; align-items: center; gap: 8px; }
.binding-editor li span { flex: 1; }
@media (max-width: 760px) { .waf-switches, .waf-grid { grid-template-columns: 1fr; } .rule-editor-head, .binding-form { grid-template-columns: 1fr; } }
</style>
