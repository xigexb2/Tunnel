<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { Switch, message } from 'ant-design-vue'
import { api, ApiError } from '../api'
import { credentialApi } from '../accounts/credential-api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import {
  inProgress, lastSuccessfulRotation, newRequestId, operationPath, rotationBlocker, rotationHours, rotationInterval,
  rotationTime, secondsPerHour, stateColor, stateLabel, validVerificationCode,
  type GatewayOperation, type GatewayRotation, type RotationAction, type RotationCapabilities,
} from './api'
import TransportTokenPanel from './TransportTokenPanel.vue'
import MaterialRotationPanel from './MaterialRotationPanel.vue'
import RotationVerificationFields from './RotationVerificationFields.vue'

const props = defineProps<{ canManage: boolean }>()

type Change = 'renew' | 'rekey'
type Dialog = { mode: 'policy'; confirming: boolean } | { mode: 'start'; action: Change; generation: string; key: string }
  | { mode: 'operation'; action: RotationAction; id: string; key: string }
const panel = ref<GatewayRotation>()
const operationSearch = ref('')
const capabilitySearch = ref('')
const operationPage = useListPage(() => (panel.value?.operations ?? []).filter(row =>
  matchesKeyword(operationSearch.value, row.id, row.actor, row.action, actionName(row.action), row.status, stateLabel(row.status),
    row.trigger, row.trigger === 'automatic' ? '自动' : '手动', row.expected_generation, row.generation,
    row.error, row.error ? errorLabel(row.error) : null)),
  () => operationSearch.value)
const capabilityPage = useListPage(() => (panel.value?.capabilities ?? []).filter(row =>
  matchesKeyword(capabilitySearch.value, row.resource, resources[row.resource], row.mode, modes[row.mode], row.reason)),
  () => capabilitySearch.value)
const capabilities = ref<RotationCapabilities>()
const selected = ref<Dialog>()
const selectedId = ref<string>()
const detail = computed(() => panel.value?.operations.find(row => selectedId.value === row.id))
const progress = computed(() => panel.value?.operations.some(row => inProgress(row.status)) ?? false)
const loading = ref(false)
const busy = ref(false)
const error = ref('')
const capabilityError = ref('')
const formError = ref('')
const password = ref('')
const verificationCode = ref('')
const draft = reactive({ enabled: true, interval: undefined as number | undefined, version: 0 })
const resources: Record<string, string> = {
  gateway_leaf: '网关证书', intermediate_ca: 'Tunnel CA 证书', trust_root: '根 CA',
  wrapping_key: '通知加密密钥', external_credentials: '外部服务凭据', console_password: '控制台登录密码',
}
const modes: Record<string, string> = {
  automatic_and_manual: '自动或手动', manual_external: '在外部服务中操作', unavailable: '当前不可用', self_service: '在账号设置中操作',
  managed_workflow: '在此页面操作',
}
const errors: Record<string, string> = {
  generation_changed: '网关证书已更新，请刷新后重试',
  request_expired: '网关证书轮换请求已过期',
  activation_interrupted: '网关证书切换中断',
  signing_failed: '网关证书签发失败',
  validity_not_extended: 'Tunnel CA 证书即将到期，无法续签有效期更长的网关证书',
  verification_failed: '新网关证书未通过验证',
  identity_write_failed: '无法保存网关证书及私钥',
}
const errorCode = /^[a-z][a-z0-9_]*$/
const errorLabel = (error: string) => Object.hasOwn(errors, error) ? errors[error]
  : errorCode.test(error) ? '未识别的轮换错误' : error
const actionName = (action: Change) => action === 'renew' ? '续签证书' : '轮换证书与私钥'
const base = '/gateway-rotation'
const policyBlocker = computed(() => rotationBlocker(capabilities.value, 'gateway_policy'))
const leafBlocker = computed(() => rotationBlocker(capabilities.value, 'gateway_leaf'))
const selectedBlocker = computed(() => selected.value?.mode === 'policy' ? policyBlocker.value : leafBlocker.value)
const lastSuccess = computed(() => lastSuccessfulRotation(panel.value?.operations ?? []))
const editingPolicy = computed(() => selected.value?.mode === 'policy' && !selected.value.confirming)
const policyInterval = computed(() => rotationInterval(draft.interval, 12))
const confirmDisabled = computed(() => Boolean(busy.value || error.value || selectedBlocker.value
  || (editingPolicy.value ? policyInterval.value == null : !password.value || !validVerificationCode(verificationCode.value))))
const title = computed(() => {
  if (selected.value?.mode === 'policy') return editingPolicy.value ? '设置网关证书自动轮换' : '确认保存自动轮换设置'
  if (selected.value?.mode === 'start') return actionName(selected.value.action) + '？'
  return selected.value?.action === 'retry' ? '重试网关证书轮换？' : '取消网关证书轮换？'
})
const submitLabel = computed(() => selected.value?.mode === 'policy' ? (editingPolicy.value ? '继续' : '验证并保存')
  : selected.value?.mode === 'operation' && selected.value.action === 'cancel' ? '取消轮换' : '提交轮换')
let timer: ReturnType<typeof setInterval> | undefined
let activeRequest: AbortController | undefined
let disposed = false

async function load(spinner = true) {
  if (activeRequest || disposed) return
  const request = new AbortController()
  activeRequest = request
  if (spinner) loading.value = true
  const [gateway, access] = await Promise.allSettled([
    api<GatewayRotation>(base, 'GET', undefined, request.signal),
    api<RotationCapabilities>('/rotation-capabilities', 'GET', undefined, request.signal),
  ])
  if (activeRequest !== request) return
  activeRequest = undefined
  loading.value = false
  if (gateway.status === 'fulfilled') {
    panel.value = gateway.value
    error.value = ''
  } else {
    error.value = gateway.reason instanceof Error ? gateway.reason.message : '无法读取网关轮换状态'
  }
  if (access.status === 'fulfilled') {
    capabilities.value = access.value
    capabilityError.value = ''
  } else {
    capabilities.value = undefined
    capabilityError.value = access.reason instanceof Error ? access.reason.message : '无法读取轮换权限'
  }
}

function open(action: Change | 'policy') {
  const state = panel.value
  if (!props.canManage || !state || busy.value || error.value) return
  if (action === 'policy') {
    if (policyBlocker.value) return
    Object.assign(draft, { enabled: state.policy.enabled, interval: state.policy.interval_secs / secondsPerHour, version: state.policy.version })
    selected.value = { mode: 'policy', confirming: false }
  } else {
    if (leafBlocker.value || progress.value) return
    selected.value = { mode: 'start', action, generation: state.active.generation, key: newRequestId() }
  }
  formError.value = ''
}

function openAction(action: RotationAction, operation: GatewayOperation) {
  if (!props.canManage || busy.value || error.value || leafBlocker.value) return
  selected.value = { mode: 'operation', action, id: operation.id, key: newRequestId() }
  formError.value = ''
}

function close() {
  password.value = ''
  verificationCode.value = ''
  selected.value = undefined
}

function editPolicy() {
  if (busy.value || selected.value?.mode !== 'policy') return
  password.value = ''
  verificationCode.value = ''
  formError.value = ''
  selected.value.confirming = false
}

async function submit() {
  const dialog = selected.value
  if (!props.canManage || !dialog || confirmDisabled.value) return
  const interval = policyInterval.value
  if (dialog.mode === 'policy' && !dialog.confirming) {
    dialog.confirming = true
    return
  }
  const verification = { password: password.value, verification_code: verificationCode.value }
  password.value = ''
  verificationCode.value = ''
  busy.value = true
  activeRequest?.abort()
  activeRequest = undefined
  loading.value = false
  formError.value = ''
  try {
    if (dialog.mode === 'policy') {
      if (interval == null) throw new Error('轮换间隔应在 1 至 12 小时之间')
      await credentialApi('/rotation-policies/gateway_leaf', 'PATCH', {
        enabled: draft.enabled, interval_seconds: interval, expected_version: draft.version, ...verification,
      })
      message.success('网关自动轮换策略已保存')
    } else {
      const result = dialog.mode === 'start'
        ? await credentialApi<{ operation_id: string }>('/rotation-operations', 'POST', {
          resource: 'gateway_leaf', expected_generation: dialog.generation, idempotency_key: dialog.key,
          action: dialog.action, ...verification,
        })
        : await credentialApi<{ operation_id: string }>(operationPath(dialog.id, 'gateway_leaf', undefined, true), 'POST', {
          action: dialog.action, idempotency_key: dialog.action === 'retry' ? dialog.key : undefined, ...verification,
        })
      message.success(dialog.action === 'cancel' ? '轮换操作已取消' : '已提交轮换请求，可在轮换记录中查看进度')
      selectedId.value = result.operation_id
    }
    close()
  } catch (reason) {
    formError.value = reason instanceof Error ? reason.message : '操作未完成，请重试'
    if (reason instanceof ApiError && reason.status === 409) {
      formError.value += '。请关闭此窗口，查看刷新后的状态再操作。'
    }
  } finally {
    busy.value = false
  }
  await load()
}

onMounted(() => {
  void load()
  timer = setInterval(() => {
    if (!busy.value && document.visibilityState === 'visible') void load(false)
  }, 5000)
})
onUnmounted(() => {
  disposed = true
  activeRequest?.abort()
  activeRequest = undefined
  clearInterval(timer)
  close()
})
</script>

<template>
  <div class="rotation-stack">
    <section class="table-panel" :aria-busy="loading">
      <div class="section-bar">
        <h2>当前网关证书</h2>
        <a-space wrap>
          <a-button :loading="loading" :disabled="busy" @click="load()">刷新</a-button>
          <template v-if="canManage && panel">
            <a-button :disabled="busy || Boolean(error || policyBlocker)" @click="open('policy')">设置自动轮换</a-button>
            <a-button :disabled="busy || progress || Boolean(error || leafBlocker)" @click="open('renew')">立即续签</a-button>
            <a-button type="primary" :disabled="busy || progress || Boolean(error || leafBlocker)" @click="open('rekey')">轮换证书与私钥</a-button>
          </template>
        </a-space>
      </div>
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <a-alert v-if="capabilityError" message="轮换权限暂不可用" :description="capabilityError" type="warning" show-icon />
      <a-spin v-if="!panel && loading" />
      <a-descriptions v-if="panel" :column="{ xs: 1, sm: 2 }" size="small" bordered>
        <a-descriptions-item label="证书中的主机名">{{ panel.active.host }}</a-descriptions-item>
        <a-descriptions-item label="当前证书版本"><code>{{ panel.active.generation }}</code></a-descriptions-item>
        <a-descriptions-item label="生效时间">{{ rotationTime(panel.active.not_before) }}</a-descriptions-item>
        <a-descriptions-item label="到期时间">{{ rotationTime(panel.active.expires_at) }}</a-descriptions-item>
        <a-descriptions-item label="自动轮换">{{ panel.policy.enabled ? '每 ' + rotationHours(panel.policy.interval_secs) + '轮换一次' : '仅手动轮换' }}</a-descriptions-item>
        <a-descriptions-item label="下次轮换时间">{{ rotationTime(panel.policy.next_at) }}</a-descriptions-item>
        <a-descriptions-item label="上次完成时间">{{ rotationTime(lastSuccess) }}</a-descriptions-item>
        <a-descriptions-item v-if="leafBlocker || policyBlocker" label="操作权限">
          <div>
            <div v-if="leafBlocker">手动轮换 · {{ leafBlocker }}</div>
            <div v-if="policyBlocker">自动轮换 · {{ policyBlocker }}</div>
          </div>
        </a-descriptions-item>
      </a-descriptions>
    </section>
    <TransportTokenPanel v-if="panel?.transport_token" :status="panel.transport_token" :stale="Boolean(error)" />
    <MaterialRotationPanel v-if="panel" :capabilities="capabilities" :can-manage="canManage" />
    <section v-if="panel" class="table-panel">
      <h2>网关证书轮换记录</h2>
      <div class="tools">
        <a-input-search v-model:value="operationSearch" placeholder="搜索操作、状态或操作人" aria-label="搜索网关证书轮换记录" allow-clear />
        <a-button :loading="loading" :disabled="busy" @click="load()">刷新</a-button>
      </div>
      <business-table :data="operationPage.visibleRows.value" stripe :row-config="{ keyField: 'id' }" empty-text="暂无匹配的网关证书轮换记录" :first-row="((operationPage.page.value) - 1) * (operationPage.pageSize.value)">
        <vxe-column title="来源" width="85"><template #default="{ row }">{{ row.trigger === 'automatic' ? '自动' : '手动' }}</template></vxe-column>
        <vxe-column title="操作类型" min-width="140"><template #default="{ row }">{{ actionName(row.action) }}</template></vxe-column>
        <vxe-column title="状态" min-width="125"><template #default="{ row }"><a-tag :color="stateColor(row.status)">{{ stateLabel(row.status) }}</a-tag></template></vxe-column>
        <vxe-column title="更新时间（北京时间）" min-width="185"><template #default="{ row }">{{ rotationTime(row.updated_at) }}</template></vxe-column>
        <vxe-column title="操作" min-width="130">
          <template #default="{ row }">
            <a-button type="link" @click="selectedId = row.id">详情</a-button>
            <a-button v-if="canManage && row.can_cancel" type="link" danger :disabled="busy || Boolean(error || leafBlocker)" @click="openAction('cancel', row)">取消</a-button>
            <a-button v-if="canManage && row.can_retry" type="link" :disabled="busy || Boolean(error || leafBlocker)" @click="openAction('retry', row)">重试</a-button>
          </template>
        </vxe-column>
      </business-table>
      <ListPagination :page="operationPage.page.value" :page-size="operationPage.pageSize.value"
        :total="operationPage.total.value" @change="operationPage.setPage" />
    </section>
    <section v-if="panel" class="table-panel">
      <h2>支持的操作</h2>
      <div class="tools">
        <a-input-search v-model:value="capabilitySearch" placeholder="搜索对象、操作方式或说明" aria-label="搜索支持的操作" allow-clear />
        <a-button :loading="loading" :disabled="busy" @click="load()">刷新</a-button>
      </div>
      <business-table :data="capabilityPage.visibleRows.value" :row-config="{ keyField: 'resource' }" stripe empty-text="暂无匹配的操作" :first-row="((capabilityPage.page.value) - 1) * (capabilityPage.pageSize.value)">
        <vxe-column title="对象" min-width="130"><template #default="{ row }">{{ Object.hasOwn(resources, row.resource) ? resources[row.resource] : '未知对象' }}</template></vxe-column>
        <vxe-column title="方式" min-width="130"><template #default="{ row }">{{ Object.hasOwn(modes, row.mode) ? modes[row.mode] : '未识别的方式' }}</template></vxe-column>
        <vxe-column field="reason" title="说明" min-width="290" />
      </business-table>
      <ListPagination :page="capabilityPage.page.value" :page-size="capabilityPage.pageSize.value"
        :total="capabilityPage.total.value" @change="capabilityPage.setPage" />
    </section>
    <a-modal :open="canManage && Boolean(selected)" :title="title" :ok-text="submitLabel" centered :confirm-loading="busy"
      :ok-button-props="{ disabled: confirmDisabled,
        danger: selected?.mode === 'operation' && selected.action === 'cancel' }"
      :cancel-button-props="{ disabled: busy }" :closable="!busy" :keyboard="!busy" :mask-closable="false" @ok="submit" @cancel="close">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-alert v-if="selected && selectedBlocker" :message="selectedBlocker" type="warning" show-icon />
      <template v-if="selected?.mode === 'start'">
        <p>操作前的证书版本 <code>{{ selected.generation }}</code></p>
        <p>轮换后，新连接会使用新证书。现有连接可继续使用原证书，直到证书到期。</p>
      </template>
      <a-form :model="draft" name="gateway-rotation-confirm" layout="vertical" @finish="submit">
        <template v-if="editingPolicy">
          <a-form-item label="启用自动轮换" html-for="gateway-rotation-enabled">
            <Switch id="gateway-rotation-enabled" v-model:checked="draft.enabled" />
          </a-form-item>
          <a-form-item label="轮换间隔（小时）" extra="可设置 1 至 12 小时，默认 6 小时。">
            <a-input-number v-model:value="draft.interval" aria-label="轮换间隔，单位小时" :min="1" :max="12" :precision="4" :step="0.5" />
          </a-form-item>
        </template>
        <template v-else-if="selected">
          <template v-if="selected.mode === 'policy'">
            <p v-if="draft.enabled && policyInterval != null">启用后，每 {{ rotationHours(policyInterval) }}轮换一次。</p>
            <p v-else>关闭后，可手动轮换网关证书。</p>
            <a-button type="link" :disabled="busy" @click="editPolicy">返回修改</a-button>
          </template>
          <RotationVerificationFields v-model:password="password" v-model:code="verificationCode" :disabled="busy" />
        </template>
        <button type="submit" hidden />
      </a-form>
    </a-modal>
    <BusinessDrawer :open="Boolean(detail)" title="网关证书轮换详情" @close="selectedId = undefined">
      <template #summary><a-tag v-if="detail" :color="stateColor(detail.status)">{{ stateLabel(detail.status) }}</a-tag></template>
      <a-descriptions v-if="detail" :column="1" size="small" bordered>
        <a-descriptions-item label="状态">{{ stateLabel(detail.status) }}</a-descriptions-item>
        <a-descriptions-item label="操作 ID">{{ detail.id }}</a-descriptions-item>
        <a-descriptions-item label="操作人">{{ detail.actor }}</a-descriptions-item>
        <a-descriptions-item label="操作前的证书版本"><code>{{ detail.expected_generation }}</code></a-descriptions-item>
        <a-descriptions-item label="新证书版本"><code>{{ detail.generation || '—' }}</code></a-descriptions-item>
        <a-descriptions-item label="当前证书版本"><code>{{ panel?.active.generation || '—' }}</code></a-descriptions-item>
        <a-descriptions-item label="发起时间">{{ rotationTime(detail.requested_at) }}</a-descriptions-item>
        <a-descriptions-item v-if="detail.error" label="错误">{{ errorLabel(detail.error) }}</a-descriptions-item>
        <a-descriptions-item v-if="detail.error && errorCode.test(detail.error)" label="错误代码"><code>{{ detail.error }}</code></a-descriptions-item>
      </a-descriptions>
    </BusinessDrawer>
  </div>
</template>

<style scoped>
.rotation-stack { display: grid; gap: 16px; }
.section-bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 12px; }
h2 { margin: 0 0 12px; font-size: 16px; }
.section-bar h2 { margin: 0; }
.ant-alert { margin-bottom: 12px; }
:deep(.ant-descriptions-item-content) { overflow-wrap: anywhere; }
</style>
