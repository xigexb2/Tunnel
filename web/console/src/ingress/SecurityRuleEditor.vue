<script setup lang="ts">
import { computed, ref, toRaw } from 'vue'
import { Checkbox } from 'ant-design-vue'
import { parseSourceList, sourceHint } from '../security/source-rules'
import { securityProtocols, type AccessAction, type Rule } from './api'

const rules = defineModel<Rule[]>({ required: true })
const props = defineProps<{ disabled: boolean; defaultAction: AccessAction }>()
const maxRules = 128
const bulk = ref(false)
const bulkSources = ref('')
const bulkAction = ref<AccessAction>()
const bulkPriority = ref<number | null>(100)
const bulkError = ref('')
const examplesOpen = ref(false)
const ids = new WeakMap<Rule, number>()
let nextId = 0
const suggestedAction = computed<AccessAction>(() => props.defaultAction === 'deny' ? 'allow' : 'deny')
const options = securityProtocols.map(value => ({ value, label: value.toUpperCase() }))
const actions = [{ value: 'allow', label: '允许' }, { value: 'deny', label: '拒绝' }]

function idFor(rule: Rule) {
  const raw = toRaw(rule)
  const existing = ids.get(raw)
  if (existing !== undefined) return existing
  const id = ++nextId
  ids.set(raw, id)
  return id
}

function update(rule: Rule, patch: Partial<Rule>) {
  const next = { ...rule, ...patch }
  ids.set(next, idFor(rule))
  rules.value = rules.value.map(row => row === rule ? next : row)
}

function addOne() {
  if (rules.value.length < maxRules) {
    rules.value = [...rules.value, { cidr: '', priority: 100, action: suggestedAction.value, enabled: true }]
  }
}

function openBulk(action: AccessAction) {
  if (bulk.value && bulkAction.value === action) {
    closeBulk()
    return
  }
  bulk.value = true
  bulkAction.value = action
  bulkError.value = ''
}

function closeBulk() {
  bulk.value = false
  bulkSources.value = ''
  bulkError.value = ''
}

function addBatch() {
  const priority = bulkPriority.value
  const action = bulkAction.value
  if (props.disabled || !action) return
  if (priority == null || !Number.isInteger(priority) || priority < 0 || priority > 65535) {
    bulkError.value = '请输入 0 到 65,535 之间的优先级。'
    return
  }
  let sources: string[]
  try {
    sources = parseSourceList(bulkSources.value)
  } catch (error) {
    bulkError.value = error instanceof Error ? error.message : sourceHint
    return
  }
  if (!sources.length) {
    bulkError.value = '请至少输入一个来源。'
    return
  }
  if (sources.length > maxRules - rules.value.length) {
    bulkError.value = `剩余 ${maxRules - rules.value.length} 条规则空间，当前输入 ${sources.length} 个来源。`
    return
  }
  rules.value = [...rules.value, ...sources.map(cidr => ({ cidr, priority, action, enabled: true }))]
  closeBulk()
}
</script>

<template>
  <section aria-label="匹配规则" class="rule-editor">
    <div class="rule-toolbar">
      <h2>匹配规则</h2>
      <a-space wrap>
        <a-button :disabled="disabled || rules.length >= maxRules" @click="addOne">添加规则</a-button>
        <a-button :disabled="disabled || rules.length >= maxRules" :aria-expanded="bulk && bulkAction === 'allow'" @click="openBulk('allow')">批量添加允许</a-button>
        <a-button :disabled="disabled || rules.length >= maxRules" :aria-expanded="bulk && bulkAction === 'deny'" @click="openBulk('deny')">批量添加拒绝</a-button>
        <a-button @click="examplesOpen = true">查看全部规则案例</a-button>
      </a-space>
    </div>
    <p class="hint">来源支持多行或逗号分隔，保存时展开为独立规则。数字越小越先匹配，同优先级按列表顺序取首条。协议和端口留空表示不限。</p>
    <div v-if="bulk" class="bulk-panel">
      <a-alert v-if="bulkError" :message="bulkError" type="error" show-icon />
      <a-form-item :label="bulkAction === 'allow' ? '批量允许的来源' : '批量拒绝的来源'" required extra="支持多行和逗号分隔，重复输入只添加一条。">
        <a-textarea v-model:value="bulkSources" aria-label="批量来源地址" :rows="4" :maxlength="12000"
          placeholder="例如 192.0.2.10&#10;GEOIP,CN&#10;IP-ASN,13335" :disabled="disabled" />
      </a-form-item>
      <a-form-item label="优先级" required>
        <a-input-number v-model:value="bulkPriority" aria-label="批量优先级" :min="0" :max="65535" :precision="0" :disabled="disabled" />
      </a-form-item>
      <a-space wrap>
        <a-button type="primary" :disabled="disabled" @click="addBatch">加入规则列表</a-button>
        <a-button :disabled="disabled" @click="closeBulk">关闭批量添加</a-button>
      </a-space>
    </div>
    <div v-for="(rule, index) in rules" :key="idFor(rule)" class="rule-card" role="group" :aria-label="'规则 ' + (index + 1)">
      <div class="rule-toolbar">
        <strong>规则 {{ index + 1 }}</strong>
        <a-space>
          <Checkbox :checked="rule.enabled" :disabled="disabled" :aria-label="'启用第 ' + (index + 1) + ' 条规则'" @update:checked="(value: boolean) => update(rule, { enabled: value })">启用</Checkbox>
          <a-button danger type="text" :disabled="disabled" :aria-label="'移除第 ' + (index + 1) + ' 条规则'" @click="rules = rules.filter(row => row !== rule)">移除</a-button>
        </a-space>
      </div>
      <div class="fields">
        <a-form-item class="source" label="来源地址或 GeoX 规则" :extra="sourceHint" required>
          <a-textarea :value="rule.cidr" :disabled="disabled" :aria-label="'规则 ' + (index + 1) + ' 的地址'"
            :rows="2" placeholder="支持多个来源，每行或逗号分隔，例如 192.0.2.0/24, GEOIP,CN" @update:value="(value: string) => update(rule, { cidr: value })" />
        </a-form-item>
        <a-form-item label="优先级" required>
          <a-input-number :value="rule.priority" :disabled="disabled" :aria-label="'规则 ' + (index + 1) + ' 的优先级'"
            :min="0" :max="65535" :precision="0" @update:value="(value: number | null) => update(rule, { priority: value ?? NaN })" />
        </a-form-item>
        <a-form-item label="命中动作" :html-for="`security-rule-action-${idFor(rule)}`" required>
          <a-select :id="`security-rule-action-${idFor(rule)}`" :value="rule.action" :disabled="disabled"
            :options="actions" @update:value="(value: AccessAction) => update(rule, { action: value })" />
        </a-form-item>
        <a-form-item label="业务协议" :html-for="`security-rule-protocol-${idFor(rule)}`">
          <a-select :id="`security-rule-protocol-${idFor(rule)}`" :value="rule.protocol ?? undefined" :disabled="disabled"
            :options="options" placeholder="不限" allow-clear @update:value="(value: Rule['protocol']) => update(rule, { protocol: value })" />
        </a-form-item>
        <a-form-item label="起始端口">
          <a-input-number :value="rule.port_start ?? undefined" :disabled="disabled" :aria-label="'规则 ' + (index + 1) + ' 的起始端口'"
            :min="1" :max="65535" :precision="0" placeholder="不限" @update:value="(value: number | null) => update(rule, { port_start: value ?? undefined })" />
        </a-form-item>
        <a-form-item label="结束端口">
          <a-input-number :value="rule.port_end ?? undefined" :disabled="disabled" :aria-label="'规则 ' + (index + 1) + ' 的结束端口'"
            :min="1" :max="65535" :precision="0" placeholder="同起始端口" @update:value="(value: number | null) => update(rule, { port_end: value ?? undefined })" />
        </a-form-item>
        <a-form-item class="remark" label="备注">
          <a-input :value="rule.remark ?? ''" :disabled="disabled" :aria-label="'规则 ' + (index + 1) + ' 的备注'"
            placeholder="例如办公网络" @update:value="(value: string) => update(rule, { remark: value })" />
        </a-form-item>
      </div>
    </div>
    <a-modal v-model:open="examplesOpen" title="安全组规则案例" :footer="null" width="760px">
      <div class="rule-examples">
        <article v-for="example in [
          { title: '单一 IP', source: '192.0.2.10', detail: '只允许或拒绝一个固定 IPv4 地址。' },
          { title: '网段与端口', source: '10.90.0.0/16', detail: '限定办公网段访问 TCP 22 端口，起始端口和结束端口填相同值即可。' },
          { title: '多个来源', source: '192.0.2.10\n198.51.100.0/24\nGEOIP,CN', detail: '同一条编辑项支持多行或逗号分隔，保存时自动展开为多条规则。' },
          { title: 'GeoX 地区', source: 'GEOIP,US', detail: '匹配 GeoIP 美国地址，其他地区继续按默认动作处理。' },
          { title: 'GeoX 排除地区', source: 'GEOIP,!CN', detail: '匹配已知的中国大陆以外地址，数据不可识别的地址不会被强行归类。' },
          { title: '自治系统', source: 'IP-ASN,13335', detail: '匹配指定 ASN，可写成 IP-ASN,AS13335。' },
          { title: '组合优先级', source: '192.0.2.10\nGEOIP,CN', detail: '数字越小越先匹配，可以先拒绝单个地址，再允许所在地区。' },
        ]" :key="example.title" class="rule-example">
          <h3>{{ example.title }}</h3>
          <code>{{ example.source }}</code>
          <p>{{ example.detail }}</p>
        </article>
      </div>
    </a-modal>
  </section>
</template>

<style scoped>
.rule-editor { margin-top: 18px; }
.rule-toolbar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px 12px; }
h2 { margin: 0; font-size: 16px; }
.hint { margin: 10px 0; color: var(--console-muted); }
.bulk-panel, .rule-card { border: 1px solid var(--console-border); border-radius: 8px; padding: 12px; margin-top: 10px; }
.rule-examples { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.rule-example { border: 1px solid var(--console-border); border-radius: 8px; padding: 12px; }
.rule-example h3 { margin: 0 0 8px; font-size: 14px; }
.rule-example code { display: block; white-space: pre-wrap; overflow-wrap: anywhere; color: var(--console-accent); }
.rule-example p { margin: 8px 0 0; color: var(--console-muted); }
.fields { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 0 12px; margin-top: 8px; }
.fields .source, .fields .remark { grid-column: span 2; }
.fields .ant-form-item { margin-bottom: 8px; }
.fields .ant-input-number { width: 100%; }
@media (max-width: 650px) { .fields { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 650px) { .rule-examples { grid-template-columns: 1fr; } }
</style>
