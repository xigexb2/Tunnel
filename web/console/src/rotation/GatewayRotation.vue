<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { Switch, message } from 'ant-design-vue'
import { api, ApiError } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import {
  inProgress, lastSuccessfulRotation, newRequestId, operationPath, rotationDuration, rotationInterval,
  rotationTime, secondsPerHour, stateColor, stateLabel,
  type GatewayOperation, type GatewayRotation, type RotationAction,
} from './api'
import MaterialRotationPanel from './MaterialRotationPanel.vue'
import './gateway-rotation.css'

const props = defineProps<{ canManage: boolean }>()

type Change = 'renew' | 'rekey'
type Dialog = { mode: 'policy'; confirming: boolean; initial: { enabled: boolean; seconds: number } }
  | { mode: 'start'; action: Change; generation: string; key: string }
  | { mode: 'operation'; action: RotationAction; id: string; key: string }
const panel = ref<GatewayRotation>()
const operationSearch = ref('')
const operationPage = useListPage(() => (panel.value?.operations ?? []).filter(row =>
  matchesKeyword(operationSearch.value, row.id, row.actor, row.action, actionName(row.action), row.status, stateLabel(row.status),
    row.trigger, row.trigger === 'automatic' ? '自动' : '手动', row.expected_generation, row.generation,
    row.error, row.error ? errorLabel(row.error) : null)),
  () => operationSearch.value)
const selected = ref<Dialog>()
const selectedId = ref<string>()
const detail = computed(() => panel.value?.operations.find(row => selectedId.value === row.id))
const progress = computed(() => panel.value?.operations.some(row => inProgress(row.status)) ?? false)
const loading = ref(false)
const busy = ref(false)
const error = ref('')
const formError = ref('')
const draft = reactive({ enabled: true, interval: undefined as number | undefined, version: 0 })
const errors: Record<string, string> = {
  generation_changed: '网关证书已更新，请刷新后重试',
  request_expired: '网关证书轮换请求已过期',
  activation_interrupted: '网关证书切换中断',
  signing_failed: '网关证书签发失败',
  validity_not_extended: 'Tunnel CA 证书即将到期，无法续签有效期更长的网关证书',
  verification_failed: '新网关证书未通过验证',
  identity_write_failed: '无法保存网关证书及私钥',
}
const errorLabel = (error: string) => Object.hasOwn(errors, error) ? errors[error]
  : '网关证书轮换未完成，请刷新证书状态后重试。'
const actionName = (action: Change) => action === 'renew' ? '续签证书' : '轮换证书与私钥'
const base = '/gateway-rotation'
const lastSuccess = computed(() => lastSuccessfulRotation(panel.value?.operations ?? []))
const editingPolicy = computed(() => selected.value?.mode === 'policy' && !selected.value.confirming)
const policyInterval = computed(() => rotationInterval(draft.interval, 12))
const policyChanged = computed(() => selected.value?.mode === 'policy' && (
  draft.enabled !== selected.value.initial.enabled || policyInterval.value !== selected.value.initial.seconds
))
const confirmDisabled = computed(() => Boolean(busy.value || error.value
  || (selected.value?.mode === 'policy' && policyInterval.value == null)))
const title = computed(() => {
  if (selected.value?.mode === 'policy') return editingPolicy.value ? '设置网关证书自动轮换' : '确认保存自动轮换设置'
  if (selected.value?.mode === 'start') return actionName(selected.value.action) + '？'
  return selected.value?.action === 'retry' ? '重试网关证书轮换？' : '取消网关证书轮换？'
})
const submitLabel = computed(() => selected.value?.mode === 'policy' ? (editingPolicy.value ? '继续' : '保存设置')
  : selected.value?.mode === 'operation' && selected.value.action === 'cancel' ? '取消轮换' : '提交轮换')
const writes = new AbortController()
let timer: ReturnType<typeof setInterval> | undefined
let activeRequest: AbortController | undefined
let disposed = false

async function load(spinner = true) {
  if (activeRequest || disposed) return
  const request = new AbortController()
  activeRequest = request
  if (spinner) loading.value = true
  try {
    const next = await api<GatewayRotation>(base, 'GET', undefined, request.signal)
    if (activeRequest !== request) return
    panel.value = next
    error.value = ''
  } catch (reason) {
    if (activeRequest === request) error.value = reason instanceof Error ? reason.message : '无法读取网关轮换状态'
  } finally {
    if (activeRequest === request) {
      activeRequest = undefined
      loading.value = false
    }
  }
}

function open(action: Change | 'policy') {
  const state = panel.value
  if (!props.canManage || !state || busy.value || error.value) return
  if (action === 'policy') {
    Object.assign(draft, { enabled: state.policy.enabled, interval: state.policy.interval_secs / secondsPerHour, version: state.policy.version })
    selected.value = { mode: 'policy', confirming: false, initial: { enabled: state.policy.enabled, seconds: state.policy.interval_secs } }
  } else {
    if (progress.value) return
    selected.value = { mode: 'start', action, generation: state.active.generation, key: newRequestId() }
  }
  formError.value = ''
}

function openAction(action: RotationAction, operation: GatewayOperation) {
  if (!props.canManage || busy.value || error.value) return
  selected.value = { mode: 'operation', action, id: operation.id, key: newRequestId() }
  formError.value = ''
}

function close() {
  selected.value = undefined
}

function editPolicy() {
  if (busy.value || selected.value?.mode !== 'policy') return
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
  busy.value = true
  activeRequest?.abort()
  activeRequest = undefined
  loading.value = false
  formError.value = ''
  try {
    if (dialog.mode === 'policy') {
      if (interval == null) throw new Error('轮换间隔应在 1 至 12 小时之间')
      await api('/rotation-policies/gateway_leaf', 'PATCH', {
        enabled: draft.enabled, interval_seconds: interval, expected_version: draft.version,
      }, writes.signal)
      writes.signal.throwIfAborted()
      message.success('网关自动轮换策略已保存')
    } else {
      const result = dialog.mode === 'start'
        ? await api<{ operation_id: string }>('/rotation-operations', 'POST', {
          resource: 'gateway_leaf', expected_generation: dialog.generation, idempotency_key: dialog.key,
          action: dialog.action,
        }, writes.signal)
        : await api<{ operation_id: string }>(operationPath(dialog.id, 'gateway_leaf', undefined, true), 'POST', {
          action: dialog.action, idempotency_key: dialog.action === 'retry' ? dialog.key : undefined,
        }, writes.signal)
      writes.signal.throwIfAborted()
      message.success(dialog.action === 'cancel' ? '轮换操作已取消' : '已提交轮换请求，可在轮换记录中查看进度')
      selectedId.value = result.operation_id
    }
    close()
  } catch (reason) {
    if (writes.signal.aborted) return
    formError.value = reason instanceof ApiError && reason.status === 409
      ? '网关证书或轮换设置已变更。请关闭窗口，查看最新状态后再试。'
      : reason instanceof Error ? reason.message : '网关证书操作未完成，请重试。'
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
  writes.abort()
  activeRequest?.abort()
  activeRequest = undefined
  clearInterval(timer)
  close()
})
</script>

<template>
  <div class="gateway-rotation">
    <section class="table-panel" :aria-busy="loading" aria-labelledby="gateway-certificate-heading">
      <div class="rotation-panel-heading">
        <h2 id="gateway-certificate-heading">网关证书</h2>
        <a-button :loading="loading" :disabled="busy" @click="load()">刷新</a-button>
      </div>
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <a-spin v-if="!panel && loading" />
      <template v-if="panel">
        <dl class="rotation-facts gateway-certificate-facts">
          <div><dt>证书主机名</dt><dd>{{ panel.active.host }}</dd></div>
          <div><dt>生效时间</dt><dd>{{ rotationTime(panel.active.not_before) }}</dd></div>
          <div><dt>到期时间</dt><dd>{{ rotationTime(panel.active.expires_at) }}</dd></div>
          <div><dt>自动轮换</dt><dd>{{ panel.policy.enabled ? '每 ' + rotationDuration(panel.policy.interval_secs) + '轮换一次' : '已关闭' }}</dd></div>
          <div v-if="panel.policy.enabled"><dt>下次轮换</dt><dd>{{ rotationTime(panel.policy.next_at) }}</dd></div>
          <div><dt>上次轮换</dt><dd>{{ rotationTime(lastSuccess) }}</dd></div>
          <div class="rotation-fact-full"><dt>证书版本</dt><dd><code>{{ panel.active.generation }}</code></dd></div>
        </dl>
        <div v-if="canManage" class="rotation-action-group">
          <div class="rotation-actions">
            <a-button :disabled="busy || Boolean(error)" @click="open('policy')">设置自动轮换</a-button>
            <a-button :disabled="busy || progress || Boolean(error)" @click="open('renew')">立即续签</a-button>
            <a-button :disabled="busy || progress || Boolean(error)" @click="open('rekey')">轮换证书与私钥</a-button>
          </div>
          <p v-if="progress" class="rotation-notice">正在轮换网关证书，可在下方查看进度。</p>
        </div>
      </template>
    </section>
    <MaterialRotationPanel v-if="panel" :can-manage="canManage"
      :transport-status="panel.transport_token"
      :transport-stale="Boolean(error)" />
    <section v-if="panel" class="table-panel">
      <h2>网关证书轮换记录</h2>
      <div class="tools">
        <a-input-search v-model:value="operationSearch" placeholder="搜索操作、状态或操作人" aria-label="搜索网关证书轮换记录" allow-clear />
        <a-button :loading="loading" :disabled="busy" @click="load()">刷新</a-button>
      </div>
      <business-table :data="operationPage.visibleRows.value" stripe custom-selection :row-config="{ keyField: 'id' }" empty-text="暂无匹配的网关证书轮换记录" :first-row="((operationPage.page.value) - 1) * (operationPage.pageSize.value)">
        <vxe-column title="来源" width="85"><template #default="{ row }">{{ row.trigger === 'automatic' ? '自动' : '手动' }}</template></vxe-column>
        <vxe-column title="操作类型" min-width="140"><template #default="{ row }">{{ actionName(row.action) }}</template></vxe-column>
        <vxe-column title="状态" min-width="125"><template #default="{ row }"><a-tag :color="stateColor(row.status)">{{ stateLabel(row.status) }}</a-tag></template></vxe-column>
        <vxe-column title="更新时间（北京时间）" min-width="185"><template #default="{ row }">{{ rotationTime(row.updated_at) }}</template></vxe-column>
        <vxe-column title="操作" min-width="130">
          <template #default="{ row }">
            <a-button type="link" @click="selectedId = row.id">详情</a-button>
            <a-button v-if="canManage && row.can_cancel" type="link" danger :disabled="busy || Boolean(error)" @click="openAction('cancel', row)">取消轮换</a-button>
            <a-button v-if="canManage && row.can_retry" type="link" :disabled="busy || Boolean(error)" @click="openAction('retry', row)">重试</a-button>
          </template>
        </vxe-column>
      </business-table>
      <ListPagination :page="operationPage.page.value" :page-size="operationPage.pageSize.value"
        :total="operationPage.total.value" @change="operationPage.setPage" />
    </section>
    <BusinessDrawer v-if="canManage && selected" modal :title="title" :width="520" :busy="busy" :dirty="policyChanged"
      @close="close">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <template v-if="selected?.mode === 'start'">
        <p>操作前的证书版本 <code>{{ selected.generation }}</code></p>
        <p>新连接使用新证书。旧连接可继续使用原证书至到期。</p>
      </template>
      <p v-else-if="selected?.mode === 'operation'">{{ selected.action === 'cancel'
        ? '取消后，待执行的轮换将停止。' : '重试后，新的轮换请求将进入队列。' }}</p>
      <a-form :model="draft" name="gateway-rotation-confirm" layout="vertical" @finish="submit">
        <template v-if="editingPolicy">
          <a-form-item label="启用自动轮换" html-for="gateway-rotation-enabled">
            <Switch id="gateway-rotation-enabled" v-model:checked="draft.enabled" />
          </a-form-item>
          <a-form-item label="轮换间隔（小时）" html-for="gateway-rotation-interval" required extra="可设置 1 至 12 小时，默认 6 小时。">
            <a-input-number id="gateway-rotation-interval" v-model:value="draft.interval" :min="1" :max="12" :precision="4" :step="0.5" :disabled="busy" />
          </a-form-item>
        </template>
        <template v-else-if="selected?.mode === 'policy'">
          <p v-if="draft.enabled && policyInterval != null">启用后，每 {{ rotationDuration(policyInterval) }}轮换一次。</p>
          <p v-else>关闭后，可手动轮换网关证书。</p>
          <a-button type="link" :disabled="busy" @click="editPolicy">返回修改</a-button>
        </template>
        <button type="submit" hidden />
      </a-form>
      <template #footer="{ requestClose }">
        <a-button :disabled="busy" @click="requestClose">取消</a-button>
        <a-button type="primary" :loading="busy" :disabled="confirmDisabled"
          :danger="selected.mode === 'operation' && selected.action === 'cancel'" @click="submit">{{ submitLabel }}</a-button>
      </template>
    </BusinessDrawer>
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
        <a-descriptions-item v-if="detail.error" label="处理提示">{{ errorLabel(detail.error) }}</a-descriptions-item>
      </a-descriptions>
    </BusinessDrawer>
  </div>
</template>
