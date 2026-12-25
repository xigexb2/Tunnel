<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { Checkbox, message } from 'ant-design-vue'
import { ApiError, api } from '../api'
import {
  getDecision, getSecurity, securityProtocols,
  type AccessAction, type SecurityDraft, type SecurityGroup, type SecurityProbe, type SecurityResources,
} from './api'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import SecurityGroupAction from './SecurityGroupAction.vue'
import SecurityGroupRowActions from './SecurityGroupRowActions.vue'
import SecurityRuleEditor from './SecurityRuleEditor.vue'
import { parseSourceList, sourceHint } from '../security/source-rules'
import { useConsole } from '../store'

const props = defineProps<{ canConfigure: boolean }>()
const state = useConsole()
const emit = defineEmits<{ activity: [groupId: string] }>()
const resources = ref<SecurityResources>()
const dialog = ref<'edit' | 'preview'>()
const groupAction = ref<{ group: SecurityGroup; action: 'disable' | 'delete' | 'replace' }>()
const busy = ref(false)
const pageError = ref('')
const formError = ref('')
const groupId = ref('')
const groupName = ref('')
const previousEnabled = ref<boolean>()
const expectedRevision = ref<string>()
const probe = reactive<SecurityProbe>({ ip: '', protocol: 'tcp', localPort: undefined })
const protocolOptions = securityProtocols.map(value => ({ value, label: value.toUpperCase() }))
const decision = ref<Awaited<ReturnType<typeof getDecision>>>()
// 预览结果只适用于上次提交的来源、协议和端口。
watch(probe, () => { decision.value = undefined })
const draft = reactive<SecurityDraft>({ name: '', description: '', enabled: true, global_enabled: false, global_order: 0, global_forced: false, default_action: 'deny', rules: [] })
const presets = [
  { value: 'deny', label: '白名单 · 默认拒绝' },
  { value: 'allow', label: '黑名单 · 默认允许' },
]
const actionLabel = (action: AccessAction) => action === 'allow' ? '允许' : '拒绝'
const keyword = ref('')
const groupActionFilter = ref<AccessAction>()
const groupStatus = ref<string>()
const groupStatuses = [{ value: 'enabled', label: '已启用' }, { value: 'disabled', label: '已停用' }]
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => (resources.value?.groups ?? []).filter(row =>
  (!groupActionFilter.value || row.default_action === groupActionFilter.value)
  && (!groupStatus.value || row.enabled === (groupStatus.value === 'enabled'))
  && matchesKeyword(keyword.value, row.name, row.description, actionLabel(row.default_action), row.enabled ? '已启用' : '已停用')),
  () => [keyword.value, groupActionFilter.value, groupStatus.value])
const groupsWithBindings = computed(() => new Set([
  ...(resources.value?.bindings ?? []).map(row => row.group_id),
  ...(resources.value?.client_bindings ?? []).map(row => row.group_id),
]))
const modalAction = computed(() => {
  if (dialog.value === 'preview') return '查看判定'
  if (dialog.value === 'edit' && previousEnabled.value === false && draft.enabled) return '保存并启用'
  return '保存'
})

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
  if (!props.canConfigure) return
  groupId.value = row?.id ?? ''
  previousEnabled.value = row?.enabled
  expectedRevision.value = row?.revision
  Object.assign(draft, {
    name: row?.name ?? '', description: row?.description ?? '',
    enabled: row?.enabled ?? true, global_enabled: row?.global_enabled ?? false,
    global_order: row?.global_order ?? 0, global_forced: row?.global_forced ?? false,
    default_action: row?.default_action ?? 'deny',
    rules: row?.rules.map(rule => ({ ...rule })) ?? [],
  })
  open('edit')
}

function open(kind: NonNullable<typeof dialog.value>) {
  formError.value = ''
  dialog.value = kind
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
  if (!name) throw new Error('请输入安全组名称')
  if (encoder.encode(name).byteLength > 120) throw new Error('请将安全组名称缩短至 120 字节以内')
  if (encoder.encode(draft.description).byteLength > 360) throw new Error('请将安全组说明缩短至 360 字节以内')
  const rules = draft.rules.flatMap((rule, index) => {
    let sources: string[]
    try {
      sources = parseSourceList(rule.cidr)
    } catch (error) {
      throw new Error('请检查第 ' + (index + 1) + ' 条规则的来源。' + (error instanceof Error ? error.message : sourceHint))
    }
    if (!sources.length) throw new Error('请检查第 ' + (index + 1) + ' 条规则的来源。' + sourceHint)
    if (!Number.isInteger(rule.priority) || rule.priority < 0 || rule.priority > 65535) {
      throw new Error(`请输入第 ${index + 1} 条规则的优先级，范围是 0 至 65535 的整数`)
    }
    const start = rule.port_start ?? undefined
    const end = rule.port_end ?? undefined
    if ((start != null && (!Number.isInteger(start) || start < 1 || start > 65535))
      || (end != null && (start == null || !Number.isInteger(end) || end < start || end > 65535))) {
      throw new Error(`请将第 ${index + 1} 条规则的端口设为 1 至 65535 的整数，结束端口须不小于起始端口`)
    }
    const remark = rule.remark?.trim()
    if (remark && (encoder.encode(remark).byteLength > 120 || /\p{Cc}/u.test(remark))) {
      throw new Error('第 ' + (index + 1) + ' 条规则的备注最多 120 字节，且不能包含控制字符')
    }
    return sources.map(cidr => ({
      ...rule, cidr, protocol: rule.protocol ?? undefined,
      port_start: start, port_end: end, remark: remark || undefined,
    }))
  })
  if (rules.length > 128) throw new Error('规则展开后超过 128 条上限，请减少来源数量')
  const base = '/security-groups'
  const config = { ...draft, name, rules }
  const input = groupId.value
    ? { ...config, previous_enabled: previousEnabled.value, expected_revision: expectedRevision.value }
    : config
  await api(groupId.value ? base + '/' + encodeURIComponent(groupId.value) : base,
    groupId.value ? 'PUT' : 'POST', input)
  message.success('安全组已保存')
}

function submit() {
  if (dialog.value !== 'preview' && !props.canConfigure) return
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
    if (dialog.value === 'edit') {
      await saveGroup().catch(async reason => {
        if (reason instanceof ApiError && reason.status === 409) {
          await refresh()
          throw new Error(`${reason.message}。请关闭编辑窗口，然后按当前状态重新打开。`)
        }
        throw reason
      })
    }
    dialog.value = undefined
    await refresh()
  }, formError).catch(error => {
    if (!dialog.value) pageError.value = error instanceof Error ? error.message : '刷新失败'
  })
}

function refreshAfterAction() {
  groupAction.value = undefined
  void load()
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
      <div class="tools">
        <a-input-search v-model:value="keyword" aria-label="搜索安全组" placeholder="搜索名称或说明" allow-clear />
        <a-select v-model:value="groupActionFilter" aria-label="按默认动作筛选安全组" placeholder="全部默认动作" :options="presets" allow-clear />
        <a-select v-model:value="groupStatus" aria-label="按状态筛选安全组" placeholder="全部状态" :options="groupStatuses" allow-clear />
      </div>
      <business-table :data="visibleRows" :loading="busy && !dialog" stripe :row-config="{ keyField: 'id' }" empty-text="暂无安全组" :first-row="((page) - 1) * (pageSize)">
        <vxe-column field="name" title="名称" min-width="140" class-name="wrap-table-cell" />
        <vxe-column field="description" title="说明" min-width="160" class-name="wrap-table-cell" />
        <vxe-column title="默认动作" width="110">
          <template #default="{ row }">{{ actionLabel(row.default_action) }}</template>
        </vxe-column>
        <vxe-column title="规则数" width="90">
          <template #default="{ row }">{{ row.rules.length }}</template>
        </vxe-column>
        <vxe-column title="全局顺序" width="100">
          <template #default="{ row }">{{ row.global_enabled ? row.global_order : '—' }}</template>
        </vxe-column>
        <vxe-column title="状态" width="96">
          <template #default="{ row }">
            <a-tag :color="row.enabled ? 'green' : 'default'">{{ row.enabled ? '已启用' : '已停用' }}</a-tag>
            <a-tag v-if="row.global_enabled" color="blue">全局</a-tag>
            <a-tag v-if="row.global_enabled && row.global_forced" color="orange">强制</a-tag>
          </template>
        </vxe-column>
        <vxe-column title="操作" min-width="320">
          <template #default="{ row }">
            <div class="security-row-actions">
              <SecurityGroupRowActions :busy="busy" :can-configure="canConfigure" :bound="groupsWithBindings.has(row.id)"
                :enabled="row.enabled" @preview="openPreview(row)" @edit="openGroup(row)" @action="action => groupAction = { group: row, action }" />
              <a-button size="small" type="link" @click="emit('activity', row.id)">活动</a-button>
            </div>
          </template>
        </vxe-column>
      </business-table>
      <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    </section>
    <SecurityGroupAction v-if="canConfigure && groupAction" :group="groupAction.group" :action="groupAction.action"
      :mappings="state.mappings" :clients="state.devices"
      @close="groupAction = undefined" @changed="refreshAfterAction" />
    <a-modal
      :open="dialog === 'preview' || (canConfigure && dialog !== undefined)"
      :title="dialog === 'preview' ? '预览 ' + groupName : groupId ? '编辑安全组' : '新建安全组'"
      :width="dialog === 'edit' ? 820 : 520"
      :confirm-loading="busy"
      :closable="!busy"
      :mask-closable="false"
      :keyboard="!busy"
      :cancel-button-props="{ disabled: busy }"
      :ok-button-props="{}"
      :ok-text="modalAction"
      @ok="submit"
      @cancel="dialog = undefined"
    >
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form v-if="dialog === 'edit'" :model="draft" layout="vertical" @finish="submit">
        <a-form-item label="名称" html-for="security-group-name" required>
          <a-input id="security-group-name" v-model:value="draft.name" :maxlength="120" :disabled="busy" />
        </a-form-item>
        <a-form-item label="说明"><a-textarea v-model:value="draft.description" aria-label="安全组说明" :maxlength="360" :disabled="busy" /></a-form-item>
        <a-form-item label="未命中时的动作" html-for="security-default-action" required extra="白名单允许指定来源，黑名单拒绝指定来源。两种方式都可混合添加例外规则。">
          <a-select id="security-default-action" v-model:value="draft.default_action" :options="presets" :disabled="busy" />
        </a-form-item>
        <Checkbox v-if="previousEnabled !== true" v-model:checked="draft.enabled" :disabled="busy">启用安全组</Checkbox>
        <Checkbox v-model:checked="draft.global_enabled" :disabled="busy">加入全局安全组策略</Checkbox>
        <a-form-item v-if="draft.global_enabled" label="全局策略顺序" extra="数值越小越先执行。多个全局安全组按此顺序逐个判定。">
          <a-input-number v-model:value="draft.global_order" :min="0" :max="2147483647" :precision="0" :disabled="busy" />
        </a-form-item>
        <Checkbox v-if="draft.global_enabled" v-model:checked="draft.global_forced" :disabled="busy">强制应用</Checkbox>
        <a-alert v-if="draft.global_enabled" type="info" show-icon message="全局安全组对所有账号可见。强制应用开启后，客户端和穿透业务不能关闭对该组的应用。" />
        <a-alert v-if="previousEnabled === false && draft.enabled" type="warning" show-icon
          message="启用后，已绑定入口将恢复按安全组规则接入。" />
        <a-alert v-else-if="previousEnabled === false" type="info" show-icon message="已绑定入口当前拒绝接入。" />
        <SecurityRuleEditor v-model="draft.rules" :disabled="busy" :default-action="draft.default_action" />
      </a-form>
      <a-form v-else-if="dialog === 'preview'" :model="probe" layout="vertical" @finish="submit">
        <a-form-item label="来源 IP" html-for="security-preview-source" required>
          <a-input id="security-preview-source" v-model:value="probe.ip" placeholder="例如 192.0.2.10" :disabled="busy" />
        </a-form-item>
        <a-form-item label="业务协议" html-for="security-preview-protocol" required>
          <a-select id="security-preview-protocol" v-model:value="probe.protocol" :options="protocolOptions" :disabled="busy" />
        </a-form-item>
        <a-form-item label="网关入口的本地端口" extra="填写网关实际收到连接的端口。留空时，仅按协议和来源判断，不匹配端口限定规则。">
          <a-input-number v-model:value="probe.localPort" aria-label="要预览的网关入口端口"
            :min="1" :max="65535" :precision="0" :disabled="busy" />
        </a-form-item>
        <p v-if="decision" role="status">
          <a-tag :color="decision.action === 'allow' ? 'green' : 'red'">{{ actionLabel(decision.action) }}</a-tag>
          {{ !decision.group_enabled ? '安全组已停用' : decision.rule_index == null ? '未命中规则，采用默认动作' : '命中第 ' + (decision.rule_index + 1) + ' 条规则' }}
        </p>
      </a-form>
    </a-modal>
  </div>
</template>

<style scoped>
.security-page { display: grid; gap: 16px; }
.security-row-actions { display: flex; align-items: center; gap: 4px; }
.section-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; }
h2 { margin: 0; font-size: 16px; }
.ant-alert { margin-bottom: 8px; }
</style>
