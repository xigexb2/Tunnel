<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { Checkbox, Modal, message } from 'ant-design-vue'
import { api, type Mapping } from '../api'
import {
  bindSecurity, getDecision, getSecurity, securityProtocols,
  type AccessAction, type SecurityDraft, type SecurityGroup, type SecurityProbe, type SecurityResources,
} from './api'
import SecurityRuleEditor from './SecurityRuleEditor.vue'

const props = defineProps<{ canConfigure: boolean; mappings: Mapping[] }>()
const resources = ref<SecurityResources>()
const dialog = ref<'edit' | 'preview' | 'binding'>()
const busy = ref(false)
const pageError = ref('')
const formError = ref('')
const groupId = ref('')
const groupName = ref('')
const probe = reactive<SecurityProbe>({ ip: '', protocol: 'tcp', localPort: undefined })
const protocolOptions = securityProtocols.map(value => ({ value, label: value.toUpperCase() }))
const decision = ref<Awaited<ReturnType<typeof getDecision>>>()
const binding = reactive({ path: '', group: '' })
const draft = reactive<SecurityDraft>({ name: '', description: '', enabled: true, default_action: 'deny', rules: [] })
const actions = [{ value: 'allow', label: '允许' }, { value: 'deny', label: '拒绝' }]
const presets = [
  { value: 'deny', label: '白名单 · 默认拒绝' },
  { value: 'allow', label: '黑名单 · 默认允许' },
]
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
const affectedEntryCount = computed(() => countBindings(groupId.value))
const isDisabling = computed(() => dialog.value === 'edit' && !draft.enabled
  && resources.value?.groups.some(group => group.id === groupId.value && group.enabled) === true)
const modalAction = computed(() => {
  if (dialog.value === 'preview') return '查看判定'
  return isDisabling.value ? '保存并停用' : '保存'
})

function countBindings(id: string) {
  return resources.value?.bindings.filter(binding => binding.group_id === id).length ?? 0
}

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
  open('edit')
}

function open(kind: NonNullable<typeof dialog.value>) {
  formError.value = ''
  dialog.value = kind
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
  Object.assign(probe, { ip: '', protocol: 'tcp', localPort: undefined })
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
    const start = rule.port_start ?? undefined
    const end = rule.port_end ?? undefined
    if ((start != null && (!Number.isInteger(start) || start < 1 || start > 65535))
      || (end != null && (start == null || !Number.isInteger(end) || end < start || end > 65535))) {
      throw new Error('请检查第 ' + (index + 1) + ' 条规则的端口范围')
    }
    const remark = rule.remark?.trim()
    if (remark && (encoder.encode(remark).byteLength > 120 || /\p{Cc}/u.test(remark))) {
      throw new Error('第 ' + (index + 1) + ' 条规则的备注最多 120 字节，且不能包含控制字符')
    }
    return {
      ...rule, cidr: rule.cidr.trim(), protocol: rule.protocol ?? undefined,
      port_start: start, port_end: end, remark: remark || undefined,
    }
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
      if (!probe.ip.trim()) throw new Error('请输入要预览的来源 IP')
      const port = probe.localPort
      if (port != null && (!Number.isInteger(port) || port < 1 || port > 65535)) {
        throw new Error('本地端口须在 1 到 65,535 之间')
      }
      decision.value = await getDecision(groupId.value, { ...probe, ip: probe.ip.trim() })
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
  const count = countBindings(row.id)
  const impact = count > 0 ? `删除会解除 ${count} 个入口的绑定，并中断这些入口的现有连接。` : ''
  const policy = count > 0 && row.enabled ? '此安全组的来源限制随即失效。' : ''
  Modal.confirm({
    title: '删除安全组「' + row.name + '」？',
    content: impact + policy + '删除后此组及其规则不可恢复。',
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
      <p class="hint">安全组按来源地址、业务协议和网关入口的本地端口判断。绑定到原生映射时，按接入 TCP 或 UDP 数据的来源地址检查。</p>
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
      :width="dialog === 'edit' ? 820 : 520"
      :confirm-loading="busy"
      :closable="!busy"
      :mask-closable="!busy"
      :keyboard="!busy"
      :cancel-button-props="{ disabled: busy }"
      :ok-text="modalAction"
      @ok="submit"
      @cancel="dialog = undefined"
    >
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form v-if="dialog === 'edit'" :model="draft" layout="vertical" @finish="submit">
        <a-form-item label="名称"><a-input v-model:value="draft.name" aria-label="安全组名称" :maxlength="120" /></a-form-item>
        <a-form-item label="说明"><a-textarea v-model:value="draft.description" aria-label="安全组说明" :maxlength="360" /></a-form-item>
        <a-form-item label="未命中时的动作" html-for="security-default-action" extra="白名单允许指定来源，黑名单拒绝指定来源。两种方式都可混合添加例外规则。">
          <a-select id="security-default-action" v-model:value="draft.default_action" :options="presets" :disabled="busy" />
        </a-form-item>
        <Checkbox v-model:checked="draft.enabled">启用安全组</Checkbox>
        <a-alert v-if="!draft.enabled && affectedEntryCount > 0" type="warning" show-icon>
          <template #message>
            <span v-if="isDisabling">停用后，{{ affectedEntryCount }} 个已绑定入口将不再受此组的来源限制，现有连接会中断。</span>
            <span v-else>此组已停用，{{ affectedEntryCount }} 个已绑定入口未受此组限制。保存会中断这些入口的现有连接。</span>
          </template>
          <template #description>绑定会保留，重新启用安全组后规则恢复生效。</template>
        </a-alert>
        <a-alert v-else-if="!draft.enabled" message="停用期间，此组不限制来源地址。" type="warning" show-icon />
        <SecurityRuleEditor v-model="draft.rules" :disabled="busy" :default-action="draft.default_action" />
      </a-form>
      <a-form v-else-if="dialog === 'preview'" :model="probe" layout="vertical" @finish="submit">
        <a-form-item label="来源 IP">
          <a-input v-model:value="probe.ip" aria-label="要预览的来源 IP" placeholder="192.0.2.10" :disabled="busy" @update:value="decision = undefined" />
        </a-form-item>
        <a-form-item label="业务协议" html-for="security-preview-protocol">
          <a-select id="security-preview-protocol" v-model:value="probe.protocol" :options="protocolOptions" :disabled="busy" @update:value="decision = undefined" />
        </a-form-item>
        <a-form-item label="网关入口的本地端口" extra="填写网关实际收到连接的端口。留空时，仅按协议和来源判断，不匹配端口限定规则。">
          <a-input-number v-model:value="probe.localPort" aria-label="要预览的网关入口端口"
            :min="1" :max="65535" :precision="0" :disabled="busy" @update:value="decision = undefined" />
        </a-form-item>
        <p v-if="decision" role="status">
          <a-tag :color="decision.action === 'allow' ? 'green' : 'red'">{{ actionLabel(decision.action) }}</a-tag>
          {{ !decision.group_enabled ? '安全组已停用' : decision.rule_index == null ? '未命中规则，采用默认动作' : '命中第 ' + (decision.rule_index + 1) + ' 条规则' }}
        </p>
      </a-form>
      <a-form v-else-if="dialog === 'binding'" :model="binding" layout="vertical" @finish="submit">
        <a-form-item label="映射" html-for="security-binding-mapping">
          <a-select id="security-binding-mapping" :value="binding.path || undefined" :options="mappingOptions" show-search option-filter-prop="label" @update:value="updatePath" />
        </a-form-item>
        <a-form-item label="安全组" html-for="security-binding-group">
          <a-select id="security-binding-group" v-model:value="binding.group" :options="groupOptions" />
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
.hint { color: var(--console-muted); }
.ant-alert { margin-bottom: 8px; }
</style>
