<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import { consoleSessionSignal } from '../../api'
import WafBindingEditor from './WafBindingEditor.vue'
import {
  getWafCatalog,
  getWafClients,
  updateWafCatalog,
  getWafRouteOptions,
  getWafEndpointOptions,
  type WafEndpointOption,
  type WafRouteOption,
  type WafCatalog,
  type WafRule,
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
const routes = ref<WafRouteOption[]>([])
const endpoints = ref<WafEndpointOption[]>([])
const routesTruncated = ref(false)
const selectedRule = ref('')
const ruleForms = ref<Record<string, WafRuleForm>>(Object.create(null))
const { advancedMode, advancedRuleIds, setAdvancedRule } = useWafEditorMode()
const previewOpen = ref(false)
const importInput = ref<HTMLInputElement>()
const formError = ref('')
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
    const [saved, clientRows, routeSnapshot, endpointSnapshot] = await Promise.all([
      getWafCatalog(consoleSessionSignal()), getWafClients(consoleSessionSignal()), getWafRouteOptions(consoleSessionSignal()), getWafEndpointOptions(consoleSessionSignal()),
    ])
    catalog.value = { ...saved, endpoints: saved.endpoints ?? {} }
    clients.value = clientRows.clients.filter(client => client.id !== 'server')
    clientsTruncated.value = clientRows.truncated
    routesTruncated.value = routeSnapshot.truncated
    routes.value = routeSnapshot.routes
    endpoints.value = endpointSnapshot.endpoints
    selectedRule.value = saved.rules[0]?.id ?? ''
    if (selectedRule.value) selectRuleEditor(saved.rules[0]!)
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '读取 WAF 规则库失败'
  } finally {
    busy.value = false
  }
}

function addRule() {
  if (!catalog.value) return
  if (catalog.value.rules.length >= 512) {
    message.warning('规则数量已达到 512 条上限')
    return
  }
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
    else formError.value = ''
  }
}
function chooseRule(id: string) {
  if (!catalog.value) return
  selectedRule.value = id
  const rule = catalog.value.rules.find(item => item.id === id)
  if (rule) selectRuleEditor(rule)
}
function selectRuleEditor(rule: WafRule) {
  if (!ruleForms.value[rule.id]) {
    const parsed = parseWafRuleSecLang(rule.seclang)
    ruleForms.value[rule.id] = parsed ?? defaultWafRuleForm()
    setAdvancedRule(rule.id, Boolean(rule.seclang.trim() && !parsed))
  }
  advancedMode.value = advancedRuleIds.value.has(rule.id)
  formError.value = advancedMode.value ? '' : validateWafRuleForm(ruleForms.value[rule.id]) ?? ''
}

function updateAdvancedText(value: string) {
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
  }
}

function toggleAdvanced(enabled: boolean) {
  const rule = selected.value
  if (!rule || enabled === advancedMode.value) return
  if (enabled && formError.value) {
    message.warning('请先修正表单中的错误，再切换编辑方式')
    return
  }
  if (!enabled) {
    // 必须依据最新文本切换，复杂规则保留在高级模式，避免被旧表单覆盖。
    const parsed = parseWafRuleSecLang(rule.seclang)
    if (!parsed) {
      message.warning('当前规则无法完整转换为表单，请继续使用高级 SecLang 编辑')
      return
    }
    ruleForms.value[rule.id] = parsed
  }
  advancedMode.value = enabled
  setAdvancedRule(rule.id, enabled)
  formError.value = ''
}

function setRuleName(name: string) {
  const rule = catalog.value?.rules.find(item => item.id === selectedRule.value)
  if (rule) rule.name = name
}

function setRuleEnabled(enabled: boolean) {
  const rule = catalog.value?.rules.find(item => item.id === selectedRule.value)
  if (rule) rule.enabled = enabled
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
    formError.value = ''
    message.success('规则已导入草稿，请保存前检查编译结果')
  } catch (reason) {
    error.value = reason instanceof Error ? `导入规则失败：${reason.message}` : '导入规则失败'
  }
}

async function save() {
  if (!catalog.value || saving.value || busy.value) return
  if (!validateLimits(catalog.value.limits)) {
    error.value = 'WAF 资源上限无效，请检查头部、请求体和处理超时设置'
    return
  }
  const encoder = new TextEncoder()
  for (const rule of catalog.value.rules) {
    const form = ruleForms.value[rule.id]
    const issue = !rule.name.trim() || encoder.encode(rule.name).length > 160 ? '请输入不超过 160 字节的规则名称'
      : !rule.seclang.trim() ? '规则文本不能为空'
        : form && !advancedRuleIds.value.has(rule.id) ? validateWafRuleForm(form) : undefined
    if (issue) {
      chooseRule(rule.id)
      error.value = issue
      message.warning(issue)
      return
    }
  }
  saving.value = true
  error.value = ''
  try {
    catalog.value = await updateWafCatalog(catalog.value, consoleSessionSignal())
    message.success('WAF 规则库已保存')
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '保存 WAF 规则库失败'
    message.error(error.value)
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<template>
  <section class="waf-catalog" aria-label="WAF 规则库">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <a-spin :spinning="busy || saving">
      <div v-if="catalog" class="waf-body" :inert="saving">
        <WafScopeSettings :catalog="catalog" />
        <a-alert v-if="clientsTruncated" type="warning" show-icon message="客户端选项超过 2048 条，仅显示前 2048 条，请先缩小客户端目录后再绑定规则。" />
        <a-alert v-if="routesTruncated" type="warning" show-icon message="公网业务选项超过 4096 条，仅显示前 4096 条，未显示的业务暂时不能绑定 WAF 规则。" />
        <div class="waf-toolbar">
          <a-button type="primary" @click="addRule">新增规则</a-button>
          <a-button @click="openImport">导入规则文件</a-button>
          <input ref="importInput" class="hidden-file-input" type="file" accept=".conf,.txt,text/plain" @change="importRules" />
          <a-button @click="previewOpen = true">预览全部启用规则</a-button>
          <a-button :loading="saving" @click="save">保存</a-button>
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
              <WafBindingEditor :key="selectedRule" :catalog="catalog" :rule-id="selectedRule" :clients="clients" :endpoints="endpoints" :routes="routes" />
            </template>
            <a-empty v-else description="选择或新增一条规则" />
          </div>
        </div>
      </div>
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
.waf-catalog, .waf-body { display: grid; gap: 16px; }
.hidden-file-input { display: none; }
.waf-toolbar { display: flex; flex-wrap: wrap; gap: 8px; }
.waf-grid { display: grid; grid-template-columns: minmax(180px, 0.3fr) minmax(0, 1fr); gap: 16px; }
.rule-list, .rule-editor { border: 1px solid var(--console-border); border-radius: 8px; padding: 12px; min-width: 0; }
.rule-list { display: grid; align-content: start; gap: 4px; }
.rule-list button { display: flex; justify-content: space-between; gap: 8px; border: 0; border-radius: 6px; background: transparent; padding: 9px; text-align: left; color: inherit; cursor: pointer; }
.rule-list button.active { background: var(--console-accent-soft); color: var(--console-accent); }
.rule-list small { color: var(--console-muted); white-space: nowrap; }
.preview-toolbar { display: flex; gap: 8px; margin-bottom: 12px; }
@media (max-width: 760px) { .waf-grid { grid-template-columns: 1fr; } }
</style>
