<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, consoleSessionSignal } from '../../api'
import type { PublicRouteInfo } from '../../ingress/public-api'
import {
  getWafCatalog,
  getWafClients,
  scopeKey,
  scopeLabel,
  updateWafCatalog,
  getWafRouteOptions,
  type WafBinding,
  type WafCatalog,
  type WafRule,
  type WafScope,
} from './waf-api'
import {
  buildWafRuleSecLang,
  defaultWafRuleForm,
  parseWafRuleSecLang,
  validateWafRuleForm,
  type WafRuleForm,
} from './waf-rule-form'
import WafRuleEditor from './WafRuleEditor.vue'
import WafScopeSettings from './WafScopeSettings.vue'
import { useWafEditorMode } from './waf-editor-mode'

const busy = ref(false)
const saving = ref(false)
const error = ref('')
const catalog = ref<WafCatalog>()
const clients = ref<import('../../api').Client[]>([])
const clientsTruncated = ref(false)
const routes = ref<PublicRouteInfo[]>([])
const routesTruncated = ref(false)
const selectedRule = ref('')
const selectedScope = ref('global')
const selectedTarget = ref('')
const draftText = ref('')
const ruleForms = ref<Record<string, WafRuleForm>>({})
const { advancedMode, advancedRuleIds, setAdvancedRule } = useWafEditorMode()
const previewOpen = ref(false)
const importInput = ref<HTMLInputElement>()
const formError = ref('')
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
const selected = computed(() => catalog.value?.rules.find(rule => rule.id === selectedRule.value))
const selectedForm = computed(() => ruleForms.value[selectedRule.value])
const previewText = computed(() => {
  if (!catalog.value) return ''
  return catalog.value.rules.filter(rule => rule.enabled && rule.seclang.trim()).map(rule => `# ${rule.name}\n${rule.seclang.trim()}`).join('\n\n')
})

async function load() {
  busy.value = true
  error.value = ''
  try {
    const [saved, clientRows, routeSnapshot] = await Promise.all([
      getWafCatalog(consoleSessionSignal()), getWafClients(consoleSessionSignal()), getWafRouteOptions(consoleSessionSignal()),
    ])
    catalog.value = saved
    clients.value = clientRows.clients.filter(client => client.id !== 'server')
    clientsTruncated.value = clientRows.truncated
    routesTruncated.value = routeSnapshot.truncated
    routes.value = routeSnapshot.routes.map(item => ({ route: { id: item.id, config: { label: item.label, kind: item.kind } } } as PublicRouteInfo))
    selectedRule.value = saved.rules[0]?.id ?? ''
    if (selectedRule.value) selectRuleEditor(saved.rules[0]!)
  } catch (reason) {
    error.value = reason instanceof ApiError ? reason.message : '读取 WAF 规则库失败'
  } finally {
    busy.value = false
  }
}

function addRule() {
  if (!catalog.value || catalog.value.rules.length >= 512) return
  saveDraftText()
  const id = `rule-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
  const form = defaultWafRuleForm()
  ruleForms.value[id] = form
  const rule: WafRule = {
    id,
    name: '新 WAF 规则',
    enabled: false,
    seclang: buildWafRuleSecLang(id, form),
  }
  catalog.value.rules.push(rule)
  selectedRule.value = id
  advancedMode.value = false
  draftText.value = rule.seclang
  formError.value = ''
}
function removeRule(id: string) {
  if (!catalog.value) return
  catalog.value.rules = catalog.value.rules.filter(rule => rule.id !== id)
  catalog.value.bindings = catalog.value.bindings.filter(binding => binding.rule_id !== id)
  delete ruleForms.value[id]
  setAdvancedRule(id, false)
  if (selectedRule.value === id) {
    selectedRule.value = catalog.value.rules[0]?.id ?? ''
    if (selectedRule.value) selectRuleEditor(catalog.value.rules[0]!)
    else draftText.value = ''
  }
}
function chooseRule(id: string) {
  if (!catalog.value) return
  saveDraftText()
  selectedRule.value = id
  const rule = catalog.value.rules.find(item => item.id === id)
  if (rule) selectRuleEditor(rule)
}
function selectRuleEditor(rule: WafRule) {
  draftText.value = rule.seclang
  if (!ruleForms.value[rule.id]) {
    const parsed = parseWafRuleSecLang(rule.seclang)
    ruleForms.value[rule.id] = parsed ?? defaultWafRuleForm()
    setAdvancedRule(rule.id, Boolean(rule.seclang.trim() && !parsed))
  }
  advancedMode.value = advancedRuleIds.value.has(rule.id)
  formError.value = ''
}

function saveDraftText() {
  const rule = catalog.value?.rules.find(item => item.id === selectedRule.value)
  if (rule && advancedMode.value) rule.seclang = draftText.value
}

function updateAdvancedText(value: string) {
  draftText.value = value
  if (advancedMode.value && selected.value) selected.value.seclang = value
}

function updateRuleForm<K extends keyof WafRuleForm>(key: K, value: WafRuleForm[K]) {
  const form = selectedForm.value
  if (!form || advancedMode.value) return
  form[key] = value
  const problem = validateWafRuleForm(form)
  formError.value = problem ?? ''
  if (!problem && selected.value) {
    selected.value.seclang = buildWafRuleSecLang(selected.value.id, form)
    draftText.value = selected.value.seclang
  }
}

function toggleAdvanced(enabled: boolean) {
  saveDraftText()
  advancedMode.value = enabled
  if (selectedRule.value) setAdvancedRule(selectedRule.value, enabled)
  formError.value = ''
  if (!enabled && selected.value && selectedForm.value) {
    const problem = validateWafRuleForm(selectedForm.value)
    if (problem) {
      formError.value = problem
      advancedMode.value = true
      if (selectedRule.value) setAdvancedRule(selectedRule.value, true)
      return
    }
    selected.value.seclang = buildWafRuleSecLang(selected.value.id, selectedForm.value)
    draftText.value = selected.value.seclang
  }
}

function setRuleName(name: string) {
  const rule = catalog.value?.rules.find(item => item.id === selectedRule.value)
  if (rule) rule.name = name
}

function setRuleEnabled(enabled: boolean) {
  const rule = catalog.value?.rules.find(item => item.id === selectedRule.value)
  if (rule) rule.enabled = enabled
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

function validateLimits(limits: WafCatalog['limits']) {
  const validHeader = Number.isInteger(limits.max_header_bytes)
    && limits.max_header_bytes >= 1024 && limits.max_header_bytes <= 1048576
  const validBody = Number.isInteger(limits.max_body_bytes)
    && limits.max_body_bytes >= 1 && limits.max_body_bytes <= 67108864
  const validTimeout = Number.isInteger(limits.request_timeout_ms)
    && limits.request_timeout_ms >= 100 && limits.request_timeout_ms <= 120000
  return validHeader && validBody && validTimeout
}

async function copyText(text: string) {
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    message.success('SecLang 已复制')
  } catch {
    error.value = '浏览器拒绝访问剪贴板，请手动复制预览内容'
  }
}

function downloadText(text: string, name: string) {
  if (!text) return
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  URL.revokeObjectURL(url)
}

function openImport() {
  importInput.value?.click()
}

async function importRules(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || !catalog.value) return
  if (catalog.value.rules.length >= 512) {
    error.value = '规则数量已达到 512 条上限'
    return
  }
  if (file.size > 4 * 1024 * 1024) {
    error.value = '单个规则文件不能超过 4 MiB'
    return
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer())
    if (!text.trim()) throw new Error('文件内容为空')
    const id = `import-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
    catalog.value.rules.push({ id, name: file.name.replace(/\.[^.]+$/, '') || '导入规则', enabled: false, seclang: text })
    selectedRule.value = id
    ruleForms.value[id] = defaultWafRuleForm()
    setAdvancedRule(id, true)
    advancedMode.value = true
    draftText.value = text
    formError.value = ''
    message.success('规则已导入草稿，请保存前检查编译结果')
  } catch (reason) {
    error.value = reason instanceof Error ? `导入规则失败：${reason.message}` : '导入规则失败'
  }
}

async function save() {
  if (!catalog.value) return
  if (!validateLimits(catalog.value.limits)) {
    error.value = 'WAF 资源上限无效，请检查头部、请求体和处理超时设置'
    return
  }
  saveDraftText()
  if (formError.value) {
    error.value = formError.value
    return
  }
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
        <WafScopeSettings :catalog="catalog" :clients="clients" />
        <a-alert v-if="clientsTruncated" type="warning" show-icon message="客户端选项超过 2048 条，仅显示前 2048 条，请先缩小客户端目录后再绑定规则。" />
        <a-alert v-if="routesTruncated" type="warning" show-icon message="公网业务选项超过 4096 条，仅显示前 4096 条，未显示的业务暂时不能绑定 WAF 规则。" />
        <div class="waf-toolbar">
          <a-button type="primary" @click="addRule">新增规则</a-button>
          <a-button @click="openImport">导入规则文件</a-button>
          <input ref="importInput" class="hidden-file-input" type="file" accept=".conf,.txt,text/plain" @change="importRules" />
          <a-button @click="previewOpen = true">预览全部启用规则</a-button>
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
            <template v-if="selected && selectedForm">
              <WafRuleEditor :rule="selected" :form="selectedForm" :advanced="advancedMode" :form-error="formError"
                @update-name="setRuleName" @update-enabled="setRuleEnabled" @update-advanced="toggleAdvanced"
                @update-form="updateRuleForm" @update-text="updateAdvancedText" @copy="copyText(selected.seclang)"
                @download="downloadText(selected.seclang, `${selected.id}.conf`)" @remove="removeRule(selected.id)" />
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
    <a-modal v-model:open="previewOpen" title="WAF SecLang 预览" :footer="null" width="860px">
      <div class="preview-toolbar">
        <a-button size="small" @click="copyText(previewText)">复制全部规则</a-button>
        <a-button size="small" @click="downloadText(previewText, 'tunnel-waf-rules.conf')">下载规则文件</a-button>
      </div>
      <a-empty v-if="!previewText" description="暂无启用且包含文本的规则" />
      <pre v-else class="generated-seclang preview-seclang">{{ previewText }}</pre>
    </a-modal>
  </section>
</template>

<style scoped>
.waf-catalog { display: grid; gap: 16px; }
.hidden-file-input { display: none; }
.waf-toolbar { display: flex; gap: 8px; }
.waf-grid { display: grid; grid-template-columns: minmax(180px, 0.3fr) minmax(0, 1fr); gap: 16px; }
.rule-list, .rule-editor { border: 1px solid var(--console-border); border-radius: 8px; padding: 12px; min-width: 0; }
.rule-list { display: grid; align-content: start; gap: 4px; }
.rule-list button { display: flex; justify-content: space-between; gap: 8px; border: 0; border-radius: 6px; background: transparent; padding: 9px; text-align: left; color: inherit; cursor: pointer; }
.rule-list button.active { background: var(--console-accent-soft); color: var(--console-accent); }
.rule-list small { color: var(--console-muted); white-space: nowrap; }
.preview-toolbar { display: flex; gap: 8px; margin-bottom: 12px; }
.binding-editor { border-top: 1px solid var(--console-border); padding-top: 12px; }
.binding-editor h3 { margin: 0 0 8px; font-size: 14px; }
.binding-form { display: grid; grid-template-columns: 180px minmax(0, 1fr) auto; gap: 8px; }
.binding-editor ul { display: grid; gap: 6px; margin: 10px 0 0; padding: 0; list-style: none; }
.binding-editor li { display: flex; align-items: center; gap: 8px; }
.binding-editor li span { flex: 1; }
@media (max-width: 760px) { .waf-switches, .waf-grid { grid-template-columns: 1fr; } .binding-form { grid-template-columns: 1fr; } }
</style>
