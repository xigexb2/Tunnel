<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, useId, watch } from 'vue'
import { Switch, message } from 'ant-design-vue'
import { api, ApiError, type Client } from '../api'
import { credentialApi } from '../accounts/credential-api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import {
  brief, inProgress, lastSuccessfulRotation, newRequestId, operationPath, rotationDuration, rotationInterval,
  rotationTime, secondsPerHour, stateColor, stateLabel,
  type DeviceOperation, type DeviceRotation, type RotationAction,
} from './api'

const props = defineProps<{ devices: Client[]; initialDevice?: string; canConfigure: boolean; fixedDevice?: boolean }>()
const emit = defineEmits<{ saving: [value: boolean] }>()
const current = ref(props.initialDevice ?? props.devices[0]?.id)
const info = ref<DeviceRotation>()
const picked = computed(() => props.devices.find(device => device.id === current.value))
const options = computed(() => props.devices.map(device => ({ label: device.label, value: device.id })))
const sourceLabels: Record<DeviceOperation['source'], string> = {
  manual: '手动', automatic: '自动', device_key: '客户端密钥',
}
const keyword = ref('')
const source = ref('')
const phase = ref('')
const sourceOptions = [{ label: '全部触发方式', value: '' },
  ...Object.entries(sourceLabels).map(([value, label]) => ({ value, label }))]
const phaseOptions = computed(() => [
  { label: '全部阶段', value: '' },
  ...Array.from(new Set(info.value?.operations.map(row => row.status)), value => ({ value, label: stateLabel(value) })),
])
const { page, pageSize, total, visibleRows, setPage } = useListPage(
  () => (info.value?.operations ?? []).filter(row => (!source.value || row.source === source.value)
    && (!phase.value || row.status === phase.value)
    && matchesKeyword(keyword.value, row.id, row.status, stateLabel(row.status), row.source, sourceLabels[row.source],
      row.old_fingerprint, row.candidate_fingerprint, row.error)),
  () => [current.value, keyword.value, source.value, phase.value],
)
const details = ref<string>()
const operation = computed(() => info.value?.operations.find(row => row.id === details.value))
const active = computed(() => info.value?.operations.some(row => inProgress(row.status) || row.status === 'needs_attention') ?? false)
const lastSuccess = computed(() => lastSuccessfulRotation(info.value?.operations ?? []))
const observedAt = ref(0)
const expired = computed(() => info.value?.expires_at != null && info.value.expires_at <= observedAt.value)
const automaticPolicy = computed(() => {
  const policy = info.value?.policy
  if (!policy?.enabled) return '仅手动轮换'
  if (policy.interval_seconds != null) return '每 ' + rotationDuration(policy.interval_seconds) + '轮换一次'
  return '到期前 ' + rotationDuration(policy.renew_before_seconds) + '轮换'
})
const busy = ref(false)
const loading = ref(false)
const issue = ref('')
const formError = ref('')
const revokePassword = ref('')
const leadField = 'device-rotation-lead-' + useId()
const passwordField = 'device-rotation-password-' + useId()
const draft = reactive({ enabled: true, lead: undefined as number | undefined, version: 0 })
const renewalLead = computed(() => rotationInterval(draft.lead, 23))
const renewalError = computed(() => renewalLead.value == null ? '请输入 1 至 23 小时的提前量。' : '')
type Dialog = { mode: 'policy'; initial: { enabled: boolean; seconds: number } }
  | { mode: 'revoke' } | { mode: 'start'; key: string; generation: number } | { mode: RotationAction; id: string }
const dialog = ref<Dialog>()
const dirty = computed(() => {
  if (dialog.value?.mode === 'revoke') return Boolean(revokePassword.value)
  if (dialog.value?.mode !== 'policy') return false
  const { initial } = dialog.value
  return draft.enabled !== initial.enabled || renewalLead.value !== initial.seconds
})
const title = computed(() => dialog.value?.mode === 'policy' ? '设置客户端证书自动轮换'
  : dialog.value?.mode === 'cancel' ? '取消轮换？'
    : dialog.value?.mode === 'retry' ? '重试轮换？'
      : dialog.value?.mode === 'revoke' ? '紧急吊销客户端证书和密钥' : '轮换客户端证书和私钥？')
const submitDisabled = computed(() => Boolean(issue.value)
  || (dialog.value?.mode === 'policy' && renewalLead.value == null)
  || (dialog.value?.mode === 'revoke' && !revokePassword.value)
  || (dialog.value?.mode === 'start' && expired.value))
const writes = new AbortController()
let timer: ReturnType<typeof setInterval> | undefined
let activeRequest: AbortController | undefined
let disposed = false

const devicePath = (id: string) => '/clients/' + encodeURIComponent(id)

function deviceErrorLabel(error: string) {
  if (error === '设备未在截止前领取证书') return '客户端未在截止前领取证书，请确认客户端在线后重试。'
  if (error === '候选证书到期，设备未确认') return '新证书已过期，请确认客户端在线后重新发起轮换。'
  if (error === '设备尚未用候选证书重新连接') return '等待客户端使用新证书重新连接。'
  return '客户端证书轮换未完成，请查看客户端的连接和证书状态。'
}

async function load(showBusy = true) {
  const id = current.value
  if (!id || activeRequest || disposed) return
  const request = new AbortController()
  activeRequest = request
  if (showBusy) loading.value = true
  try {
    const result = await api<DeviceRotation>(devicePath(id) + '/rotation', 'GET', undefined, request.signal)
    if (activeRequest === request && current.value === id) {
      info.value = result
      observedAt.value = Math.floor(Date.now() / 1000)
      issue.value = ''
    }
  } catch (error) {
    if (activeRequest === request && current.value === id) {
      issue.value = error instanceof Error ? error.message : '无法读取客户端证书状态'
    }
  } finally {
    if (activeRequest === request) stopReading()
  }
}

function stopReading() {
  const request = activeRequest
  activeRequest = undefined
  loading.value = false
  request?.abort()
}

watch(current, () => {
  stopReading()
  info.value = undefined
  details.value = undefined
  phase.value = ''
  issue.value = ''
  closeDialog()
  void load()
})
watch(options, rows => {
  if (!rows.some(row => row.value === current.value)) current.value = rows[0]?.value
}, { immediate: true })

function closeDialog() {
  dialog.value = undefined
  revokePassword.value = ''
}

function open(mode: 'policy' | 'start' | 'revoke') {
  if (!props.canConfigure) return
  if (!info.value) return
  if (mode === 'policy') {
    const policy = info.value.policy
    Object.assign(draft, { enabled: policy.enabled, lead: policy.renew_before_seconds / secondsPerHour, version: policy.version })
    dialog.value = { mode, initial: { enabled: policy.enabled, seconds: policy.renew_before_seconds } }
  } else if (mode === 'start') {
    if (expired.value) return
    dialog.value = { mode, key: newRequestId(), generation: info.value.generation }
  } else {
    revokePassword.value = ''
    dialog.value = { mode }
  }
  formError.value = ''
}

function openAction(mode: RotationAction, row: DeviceOperation) {
  if (!props.canConfigure) return
  formError.value = ''
  dialog.value = { mode, id: row.id }
}

async function submit() {
  const selected = dialog.value
  const id = current.value
  if (!id || !selected || busy.value || issue.value || !props.canConfigure
    || (selected.mode === 'start' && expired.value)) return
  const password = revokePassword.value
  revokePassword.value = ''
  busy.value = true
  emit('saving', true)
  stopReading()
  formError.value = ''
  const path = devicePath(id)
  try {
    if (selected.mode === 'policy') {
      const lead = renewalLead.value
      if (lead == null) throw new Error('提前时间应在 1 至 23 小时之间')
      await api('/rotation-policies/device', 'PATCH', {
        device_id: id, enabled: draft.enabled, interval_seconds: lead, expected_version: draft.version,
      }, writes.signal)
      writes.signal.throwIfAborted()
      message.success('客户端证书自动轮换设置已保存')
    } else if (selected.mode === 'revoke') {
      if (!password) throw new Error('请输入当前登录密码')
      await credentialApi(path + '/revoke', 'POST', { password }, writes.signal)
      writes.signal.throwIfAborted()
      message.success('客户端证书和密钥已吊销')
    } else {
      const result = selected.mode === 'start'
        ? await api<{ operation_id: string }>('/rotation-operations', 'POST', {
          resource: 'device', device_id: id, action: 'rekey',
          expected_generation: String(selected.generation), idempotency_key: selected.key,
        }, writes.signal)
        : await api<{ operation_id: string }>(operationPath(selected.id, 'device', id, true), 'POST', {
          action: selected.mode,
        }, writes.signal)
      writes.signal.throwIfAborted()
      message.success(selected.mode === 'cancel' ? '轮换操作已取消' : '已提交轮换请求，可在轮换记录中查看进度')
      details.value = result.operation_id
    }
    closeDialog()
  } catch (error) {
    if (writes.signal.aborted) return
    formError.value = error instanceof ApiError && error.status === 409
      ? '客户端证书或轮换设置已变更。请关闭窗口，查看最新状态后再试。'
      : error instanceof Error ? error.message : '证书操作未完成，请重试。'
  } finally {
    busy.value = false
    emit('saving', false)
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
  stopReading()
  clearInterval(timer)
  closeDialog()
})
</script>

<template>
  <div class="rotation-stack">
    <section class="table-panel" :aria-busy="loading">
      <div class="section-bar">
        <a-select v-if="!fixedDevice" v-model:value="current" aria-label="选择客户端" placeholder="选择客户端" :options="options" :disabled="busy"
          class="device-select" show-search option-filter-prop="label" />
        <a-space wrap>
          <a-button :loading="loading" :disabled="!current || busy" @click="load()">刷新</a-button>
          <a-button v-if="canConfigure && info && !info.revocation" :disabled="busy || Boolean(issue)" @click="open('policy')">设置自动轮换</a-button>
          <a-button v-if="canConfigure && info && !info.revocation" type="primary"
            :disabled="busy || active || expired || !info.fingerprint || Boolean(issue)" @click="open('start')">轮换证书和私钥</a-button>
          <a-button v-if="canConfigure && info && !info.revocation" danger :disabled="busy || Boolean(issue)" @click="open('revoke')">紧急吊销</a-button>
        </a-space>
      </div>
      <a-alert v-if="issue" :message="issue" type="error" show-icon />
      <a-alert v-if="info?.revocation" :message="'客户端证书已吊销 · ' + rotationTime(info.revocation.revoked_at)"
        description="该客户端的全部证书和密钥均已失效。请添加新的客户端接入。" type="warning" show-icon />
      <a-alert v-else-if="expired" message="客户端证书已过期"
        description="证书过期后客户端无法连接。可在下方查看最近的轮换记录。" type="warning" show-icon />
      <p v-if="!devices.length">添加客户端后可查看它的证书和轮换记录。</p>
      <a-spin v-if="!info && loading" />
      <a-descriptions v-if="info" :column="{ xs: 1, sm: 2 }" size="small" bordered>
        <a-descriptions-item label="当前证书版本">{{ info.generation || '尚未签发' }}</a-descriptions-item>
        <a-descriptions-item label="到期时间">{{ rotationTime(info.expires_at) }}</a-descriptions-item>
        <a-descriptions-item label="控制连接">{{ !info.revocation && picked?.online ? '在线' : '离线' }}</a-descriptions-item>
        <a-descriptions-item label="自动轮换">{{ automaticPolicy }}</a-descriptions-item>
        <a-descriptions-item label="下次轮换时间">
          {{ info.next_at ? rotationTime(info.next_at) + '，客户端需在线' : '—' }}
        </a-descriptions-item>
        <a-descriptions-item label="上次完成时间">{{ rotationTime(lastSuccess) }}</a-descriptions-item>
        <a-descriptions-item label="证书指纹"><code>{{ info.fingerprint || '—' }}</code></a-descriptions-item>
      </a-descriptions>
    </section>
    <section v-if="info" class="table-panel">
      <h2>证书轮换记录</h2>
      <div class="rotation-filters">
        <a-input-search v-model:value="keyword" placeholder="搜索操作、状态或证书指纹" aria-label="搜索轮换记录" allow-clear />
        <a-select v-model:value="source" :options="sourceOptions" aria-label="轮换触发方式" />
        <a-select v-model:value="phase" :options="phaseOptions" aria-label="轮换状态" />
      </div>
      <business-table :data="visibleRows" stripe :row-config="{ keyField: 'id' }" empty-text="暂无匹配的轮换记录" :first-row="((page) - 1) * (pageSize)">
        <vxe-column title="来源" width="88">
          <template #default="{ row }">{{ sourceLabels[row.source as DeviceOperation['source']] }}</template>
        </vxe-column>
        <vxe-column title="证书版本" width="105"><template #default="{ row }">{{ row.expected_generation }} → {{ row.target_generation }}</template></vxe-column>
        <vxe-column title="状态" min-width="125"><template #default="{ row }"><a-tag :color="stateColor(row.status)">{{ stateLabel(row.status) }}</a-tag></template></vxe-column>
        <vxe-column title="更新时间（北京时间）" min-width="185"><template #default="{ row }">{{ rotationTime(row.updated_at) }}</template></vxe-column>
        <vxe-column title="操作" min-width="135">
          <template #default="{ row }">
            <a-button type="link" @click="details = row.id">详情</a-button>
            <a-button v-if="canConfigure && row.can_cancel" type="link" danger :disabled="busy || Boolean(issue)" @click="openAction('cancel', row)">取消</a-button>
            <a-button v-if="canConfigure && row.can_retry" type="link" :disabled="busy || Boolean(issue)" @click="openAction('retry', row)">重试</a-button>
          </template>
        </vxe-column>
      </business-table>
      <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    </section>
    <BusinessDrawer v-if="canConfigure && dialog" :modal="fixedDevice || dialog.mode === 'revoke'"
      :title="title" :description="picked?.label" :width="520" :busy="busy" :dirty="dirty"
      @close="closeDialog()">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form v-if="dialog?.mode === 'policy'" :model="draft" layout="vertical" @finish="submit">
        <a-form-item label="启用自动轮换" html-for="device-rotation-enabled">
          <Switch id="device-rotation-enabled" v-model:checked="draft.enabled" :disabled="busy" />
        </a-form-item>
        <a-form-item label="到期前提前量（小时）" :html-for="leadField" required :help="renewalError || undefined"
          :validate-status="renewalError ? 'error' : undefined" :extra="info?.policy.interval_seconds != null
          ? '保存后按到期时间轮换，提前量可设置 1 至 23 小时。' : '可设置 1 至 23 小时。'">
          <a-input-number :id="leadField" v-model:value="draft.lead" :min="1" :max="23" :precision="4" :step="0.5" :disabled="busy" />
        </a-form-item>
      </a-form>
      <p v-else-if="dialog?.mode === 'start'">客户端会生成新私钥并申请新证书，轮换时控制连接可能会重连。离线客户端需要在轮换期限内上线。</p>
      <p v-else-if="dialog?.mode === 'cancel'">将停止该轮换操作，当前证书保持有效。</p>
      <a-form v-else-if="dialog?.mode === 'revoke'" :model="{ revokePassword }" layout="vertical" @finish="submit">
        <p>将立即断开该客户端的连接，并永久吊销全部证书和密钥。</p>
        <a-form-item label="当前登录密码" name="revokePassword" :html-for="passwordField" required>
          <a-input-password :id="passwordField" v-model:value="revokePassword" autocomplete="current-password"
            :maxlength="256" :disabled="busy" />
        </a-form-item>
        <button type="submit" hidden />
      </a-form>
      <p v-else>服务端会核对当前证书版本和轮换期限，再重试。</p>
      <template #footer="{ requestClose }">
        <a-button :disabled="busy" @click="requestClose">取消</a-button>
        <a-button type="primary" :danger="dialog.mode === 'revoke'" :disabled="submitDisabled" :loading="busy" @click="submit">
          {{ dialog.mode === 'policy' ? '保存设置' : dialog.mode === 'revoke' ? '吊销证书和密钥' : '确认操作' }}
        </a-button>
      </template>
    </BusinessDrawer>
    <BusinessDrawer v-if="operation" :modal="fixedDevice" :dirty="false" title="证书轮换详情"
      :description="picked?.label" :width="620" @close="details = undefined">
      <template #summary>
        <span class="operation-id">操作 ID <code>{{ operation.id }}</code></span>
      </template>
      <a-descriptions :column="1" size="small" bordered>
        <a-descriptions-item label="触发">{{ sourceLabels[operation.source] }}</a-descriptions-item>
        <a-descriptions-item label="阶段">{{ stateLabel(operation.status) }}</a-descriptions-item>
        <a-descriptions-item label="原证书版本 / 目标版本">{{ operation.expected_generation }} / {{ operation.target_generation }}</a-descriptions-item>
        <a-descriptions-item label="当前证书版本">{{ info?.generation || '—' }}</a-descriptions-item>
        <a-descriptions-item label="旧 / 候选指纹">{{ brief(operation.old_fingerprint) }} / {{ brief(operation.candidate_fingerprint) }}</a-descriptions-item>
        <a-descriptions-item label="发起时间">{{ rotationTime(operation.created_at) }}</a-descriptions-item>
        <a-descriptions-item label="截止时间">{{ rotationTime(operation.deadline) }}</a-descriptions-item>
        <a-descriptions-item label="旧连接截止时间">{{ rotationTime(operation.drain_until) }}</a-descriptions-item>
        <a-descriptions-item v-if="operation.error" label="处理提示">{{ deviceErrorLabel(operation.error) }}</a-descriptions-item>
      </a-descriptions>
    </BusinessDrawer>
  </div>
</template>

<style scoped>
.rotation-stack { display: grid; gap: 16px; }
.section-bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 12px; }
.device-select { width: min(320px, 100%); }
.rotation-filters { display: flex; flex-wrap: wrap; gap: 8px; margin-block-end: 12px; }
.rotation-filters :deep(.ant-input-search) { flex: 1 1 210px; max-inline-size: 320px; }
.rotation-filters :deep(.ant-select) { min-inline-size: 112px; }
.operation-id { overflow-wrap: anywhere; }
h2 { margin: 0 0 12px; font-size: 16px; }
.ant-alert { margin-bottom: 12px; }
:deep(.ant-descriptions-item-content) { overflow-wrap: anywhere; }
</style>
