<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { Checkbox, Modal, message } from 'ant-design-vue'
import { api, type Mapping } from '../api'
import {
  bindSecurity, getDecision, getSecurity,
  type AccessAction, type SecurityDraft, type SecurityGroup, type SecurityResources,
} from './api'

const props = defineProps<{ canConfigure: boolean; mappings: Mapping[] }>()
const resources = ref<SecurityResources>()
const dialog = ref<'edit' | 'preview' | 'binding'>()
const busy = ref(false)
const pageError = ref('')
const formError = ref('')
const groupId = ref('')
const groupName = ref('')
const testIp = ref('')
const decision = ref<Awaited<ReturnType<typeof getDecision>>>()
const binding = reactive({ path: '', group: '' })
const draft = reactive<SecurityDraft>({ name: '', description: '', enabled: true, default_action: 'deny', rules: [] })
const actions = [{ value: 'allow', label: '允许' }, { value: 'deny', label: '拒绝' }]
const actionLabel = (action: AccessAction) => action === 'allow' ? '允许' : '拒绝'
const groupOptions = computed(() => [
  { value: '', label: '解除绑定' },
  ...(resources.value?.groups ?? []).map(row => ({
    value: row.id, label: row.enabled ? row.name : row.name + '（已停用）',
  })),
])
const mappingOptions = computed(() => props.mappings.map(row => ({ value: row.path, label: row.label + ' · ' + row.path })))
const boundGroups = computed(() => new Map(resources.value?.bindings.map(row => [row.path, row.group_id])))
const bindingRows = computed(() => (resources.value?.bindings ?? []).map(row => ({
  path: row.path,
  mapping: props.mappings.find(mapping => mapping.path === row.path)?.label ?? '',
  group: resources.value?.groups.find(group => group.id === row.group_id)?.name ?? row.group_id,
})))
let nextRule = 0
const ruleKeys = ref<number[]>([])

async function refresh() {
  resources.value = await getSecurity()
}

async function run(action: () => Promise<void>, target = pageError) {
  if (busy.value) return
  target.value = ''
  busy.value = true
  try {
    await action()
  } catch (error) {
    target.value = error instanceof Error ? error.message : '操作失败，请重试'
    throw error
  } finally {
    busy.value = false
  }
}

const load = () => run(refresh).catch(() => undefined)
onMounted(load)

function openGroup(row?: SecurityGroup) {
  groupId.value = row?.id ?? ''
  Object.assign(draft, {
    name: row?.name ?? '', description: row?.description ?? '',
    enabled: row?.enabled ?? true, default_action: row?.default_action ?? 'deny',
    rules: row?.rules.map(rule => ({ ...rule })) ?? [],
  })
  ruleKeys.value = draft.rules.map(() => ++nextRule)
  open('edit')
}

function open(kind: NonNullable<typeof dialog.value>) {
  formError.value = ''
  dialog.value = kind
}

function addRule() {
  draft.rules.push({ cidr: '', priority: 100, action: 'allow', enabled: true })
  ruleKeys.value.push(++nextRule)
}

function removeRule(index: number) {
  draft.rules.splice(index, 1)
  ruleKeys.value.splice(index, 1)
}

function updatePath(path: string) {
  binding.path = path
  binding.group = boundGroups.value.get(path) ?? ''
}

function openBinding(path = '') {
  updatePath(path)
  open('binding')
}

function openPreview(row: SecurityGroup) {
  groupId.value = row.id
  groupName.value = row.name
  testIp.value = ''
  decision.value = undefined
  open('preview')
}

async function saveGroup() {
  const encoder = new TextEncoder()
  const name = draft.name.trim()
  if (!name || encoder.encode(name).byteLength > 120) throw new Error('组名必填且不能超过 120 字节')
  if (encoder.encode(draft.description).byteLength > 360) throw new Error('说明不能超过 360 字节')
  const rules = draft.rules.map((rule, index) => {
    if (!rule.cidr.trim() || !Number.isInteger(rule.priority) || rule.priority < 0 || rule.priority > 65535) {
      throw new Error('请检查第 ' + (index + 1) + ' 条规则的地址和优先级')
    }
    return { ...rule, cidr: rule.cidr.trim() }
  })
  const base = '/security-groups'
  await api(groupId.value ? base + '/' + encodeURIComponent(groupId.value) : base,
    groupId.value ? 'PUT' : 'POST', { ...draft, name, rules })
  message.success('安全组已保存')
}

function submit() {
  return run(async () => {
    if (dialog.value === 'preview') {
      decision.value = undefined
      if (!testIp.value.trim()) throw new Error('请输入要预览的来源 IP')
      decision.value = await getDecision(groupId.value, testIp.value.trim())
      return
    }
    if (dialog.value === 'binding') {
      if (!binding.path) throw new Error('请选择映射')
      await bindSecurity(binding.path, binding.group || null)
      message.success(binding.group ? '安全组绑定已应用' : '安全组绑定已解除')
    } else {
      await saveGroup()
    }
    dialog.value = undefined
    await refresh()
  }, formError).catch(error => {
    if (!dialog.value) pageError.value = error instanceof Error ? error.message : '刷新失败'
  })
}

function removeGroup(row: SecurityGroup) {
  const count = bindingRows.value.filter(binding => boundGroups.value.get(binding.path) === row.id).length
  Modal.confirm({
    title: '删除安全组「' + row.name + '」？',
    content: count > 0
      ? '此组绑定了 ' + count + ' 条映射，删除后这些映射不再由该安全组限制来源地址。'
      : '删除后此组及其规则不可恢复。',
    okText: '删除安全组', okType: 'danger', cancelText: '取消',
    onOk: () => run(async () => {
      await api('/security-groups/' + encodeURIComponent(row.id), 'DELETE')
      message.success('安全组已删除')
      await refresh()
    }),
  })
}
</script>

<template>
  <div class="security-page">
    <a-alert v-if="pageError" :message="pageError" type="error" show-icon closable @close="pageError = ''" />
    <section class="table-panel" aria-label="安全组与规则" :aria-busy="busy">
      <div class="section-bar">
        <h2>访问规则</h2>
        <a-space wrap>
          <a-button :loading="busy && !dialog" @click="load">刷新</a-button>
          <a-button v-if="canConfigure" type="primary" :disabled="busy" @click="openGroup()">新建安全组</a-button>
        </a-space>
      </div>
      <vxe-table :data="resources?.groups ?? []" stripe :row-config="{ keyField: 'id' }" empty-text="暂无安全组">
        <vxe-column field="name" title="名称" min-width="140" show-overflow />
        <vxe-column field="description" title="说明" min-width="160" show-overflow />
        <vxe-column title="默认动作" width="110">
          <template #default="{ row }">{{ actionLabel(row.default_action) }}</template>
        </vxe-column>
        <vxe-column title="规则数" width="90">
          <template #default="{ row }">{{ row.rules.length }}</template>
        </vxe-column>
        <vxe-column title="状态" width="96">
          <template #default="{ row }"><a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag></template>
        </vxe-column>
        <vxe-column title="操作" min-width="230">
          <template #default="{ row }">
            <a-button type="link" :disabled="busy" @click="openPreview(row)">预览匹配</a-button>
            <a-button v-if="canConfigure" type="link" :disabled="busy" @click="openGroup(row)">编辑</a-button>
            <a-button v-if="canConfigure" type="link" danger :disabled="busy" @click="removeGroup(row)">删除</a-button>
          </template>
        </vxe-column>
      </vxe-table>
    </section>
    <section class="table-panel" aria-label="映射绑定">
      <div class="section-bar">
        <h2>映射绑定</h2>
        <a-button v-if="canConfigure" :disabled="busy || !mappings.length || !resources?.groups.length" @click="openBinding()">绑定映射</a-button>
      </div>
      <vxe-table :data="bindingRows" stripe :row-config="{ keyField: 'path' }" empty-text="暂无安全组绑定">
        <vxe-column field="mapping" title="映射名称" min-width="130" show-overflow />
        <vxe-column field="path" title="映射标识" min-width="130" show-overflow />
        <vxe-column field="group" title="安全组" min-width="130" show-overflow />
        <vxe-column v-if="canConfigure" title="操作" width="100">
          <template #default="{ row }"><a-button type="link" :disabled="busy" @click="openBinding(row.path)">修改</a-button></template>
        </vxe-column>
      </vxe-table>
    </section>
    <a-modal
      :open="dialog !== undefined"
      :title="dialog === 'preview' ? '预览 ' + groupName : dialog === 'binding' ? '修改映射绑定' : groupId ? '编辑安全组' : '新建安全组'"
      :width="dialog === 'edit' ? 720 : 500"
      :confirm-loading="busy"
      :closable="!busy"
      :mask-closable="!busy"
      :keyboard="!busy"
      :cancel-button-props="{ disabled: busy }"
      :ok-text="dialog === 'preview' ? '查看判定' : '保存'"
      @ok="submit"
      @cancel="dialog = undefined"
    >
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form v-if="dialog === 'edit'" :model="draft" layout="vertical" @finish="submit">
        <a-form-item label="名称"><a-input v-model:value="draft.name" aria-label="安全组名称" :maxlength="120" /></a-form-item>
        <a-form-item label="说明"><a-textarea v-model:value="draft.description" aria-label="安全组说明" :maxlength="360" /></a-form-item>
        <a-form-item label="未命中时的动作"><a-select v-model:value="draft.default_action" aria-label="默认动作" :options="actions" /></a-form-item>
        <Checkbox v-model:checked="draft.enabled">启用安全组</Checkbox>
        <a-alert v-if="!draft.enabled" message="停用后，绑定的映射将不再由此安全组限制来源地址。" type="warning" show-icon />
        <div class="section-bar rules-title">
          <h2>匹配规则</h2>
          <a-button :disabled="draft.rules.length >= 128" @click="addRule">添加规则</a-button>
        </div>
        <p class="hint">优先级数字越小越先匹配。同优先级按表单顺序执行。</p>
        <div v-for="(rule, index) in draft.rules" :key="ruleKeys[index]" class="rule">
          <label>
            来源 IP 或 CIDR
            <a-input v-model:value="rule.cidr" :aria-label="'规则 ' + (index + 1) + ' 的地址'" placeholder="192.0.2.0/24 或 2001:db8::/32" />
          </label>
          <label>
            优先级
            <a-input-number v-model:value="rule.priority" :aria-label="'规则 ' + (index + 1) + ' 的优先级'" :min="0" :max="65535" :precision="0" />
          </label>
          <label>
            命中动作
            <a-select v-model:value="rule.action" :aria-label="'规则 ' + (index + 1) + ' 的动作'" :options="actions" />
          </label>
          <a-space>
            <Checkbox v-model:checked="rule.enabled" :aria-label="'启用第 ' + (index + 1) + ' 条规则'">启用</Checkbox>
            <a-button danger type="text" :aria-label="'移除第 ' + (index + 1) + ' 条规则'" @click="removeRule(index)">移除</a-button>
          </a-space>
        </div>
      </a-form>
      <a-form v-else-if="dialog === 'preview'" layout="vertical" @submit="submit">
        <a-form-item label="来源 IP">
          <a-input v-model:value="testIp" aria-label="要预览的来源 IP" placeholder="192.0.2.10" @update:value="decision = undefined" />
        </a-form-item>
        <p v-if="decision" role="status">
          <a-tag :color="decision.action === 'allow' ? 'green' : 'red'">{{ actionLabel(decision.action) }}</a-tag>
          {{ decision.rule_index == null ? '无规则命中' : '命中第 ' + (decision.rule_index + 1) + ' 条规则' }}
        </p>
      </a-form>
      <a-form v-else-if="dialog === 'binding'" :model="binding" layout="vertical" @finish="submit">
        <a-form-item label="映射">
          <a-select :value="binding.path || undefined" aria-label="选择映射" :options="mappingOptions" show-search option-filter-prop="label" @update:value="updatePath" />
        </a-form-item>
        <a-form-item label="安全组">
          <a-select v-model:value="binding.group" aria-label="选择安全组" :options="groupOptions" />
        </a-form-item>
        <a-alert v-if="binding.path && !binding.group && boundGroups.has(binding.path)" message="解除绑定后，此映射不再由该安全组限制来源地址。" type="warning" show-icon />
      </a-form>
    </a-modal>
  </div>
</template>

<style scoped>
.security-page { display: grid; gap: 16px; }
.section-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; }
h2 { margin: 0; font-size: 16px; }
.rules-title { margin-top: 18px; }
.hint { color: #526173; }
.rule { display: grid; grid-template-columns: minmax(190px, 2fr) 100px 112px auto; gap: 12px; align-items: end; padding: 12px 0; border-top: 1px solid #e1e7ef; }
.rule label { display: grid; gap: 4px; }
.rule .ant-input-number { width: 100%; }
.ant-alert { margin-bottom: 8px; }
@media (max-width: 650px) {
  .rule { grid-template-columns: 1fr 1fr; }
  .rule label:first-child { grid-column: 1 / -1; }
}
</style>
