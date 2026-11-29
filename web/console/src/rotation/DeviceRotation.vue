<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { Checkbox, message } from 'ant-design-vue'
import { api, ApiError, type Device } from '../api'
import { brief, inProgress, newRequestId, seconds, stateColor, stateLabel, type DeviceOperation, type DeviceRotation, type RotationAction } from './api'

const props = defineProps<{ devices: Device[]; initialDevice?: string; canConfigure: boolean }>()
const current = ref(props.initialDevice ?? props.devices[0]?.id)
const info = ref<DeviceRotation>()
const picked = computed(() => props.devices.find(device => device.id === current.value))
const options = computed(() => props.devices.map(device => ({ label: device.label, value: device.id })))
const details = ref<string>()
const operation = computed(() => info.value?.operations.find(row => row.id === details.value))
const active = computed(() => info.value?.operations.some(row => inProgress(row.status) || row.status === 'needs_attention') ?? false)
const busy = ref(false)
const loading = ref(false)
const selectedId = ref('')
const issue = ref('')
const formError = ref('')
const draft = reactive({ enabled: true, lead: undefined as number | undefined, version: 0 })
type Dialog = { mode: 'policy' } | { mode: 'start'; key: string; generation: number } | { mode: RotationAction; id: string }
const dialog = ref<Dialog>()
const title = computed(() => dialog.value?.mode === 'policy' ? '修改设备自动轮换'
  : dialog.value?.mode === 'cancel' ? '取消轮换？'
    : dialog.value?.mode === 'retry' ? '重试轮换？' : '轮换设备证书和私钥？')
let timer: ReturnType<typeof setInterval> | undefined
let request = 0

const devicePath = (id: string) => '/devices/' + encodeURIComponent(id)

async function load(showBusy = true) {
  const id = current.value
  if (!id || selectedId.value === id) return
  const sequence = ++request
  selectedId.value = id
  if (showBusy) loading.value = true
  try {
    const result = await api<DeviceRotation>(devicePath(id) + '/rotation')
    if (sequence === request && current.value === id) {
      info.value = result
      issue.value = ''
    }
  } catch (error) {
    if (sequence === request && current.value === id) {
      issue.value = error instanceof Error ? error.message : '无法读取设备证书状态'
    }
  } finally {
    if (sequence === request) {
      selectedId.value = ''
      loading.value = false
    }
  }
}

watch(current, () => {
  request++
  selectedId.value = ''
  info.value = undefined
  details.value = undefined
  issue.value = ''
  dialog.value = undefined
  void load()
})
watch(options, rows => {
  if (!rows.some(row => row.value === current.value)) current.value = rows[0]?.value
})

function open(mode: 'policy' | 'start') {
  if (!info.value) return
  if (mode === 'policy') {
    const policy = info.value.policy
    Object.assign(draft, { enabled: policy.enabled, lead: policy.renew_before_seconds, version: policy.version })
    dialog.value = { mode }
  } else {
    dialog.value = { mode, key: newRequestId(), generation: info.value.generation }
  }
  formError.value = ''
}

function openAction(mode: RotationAction, row: DeviceOperation) {
  formError.value = ''
  dialog.value = { mode, id: row.id }
}

async function submit() {
  const selected = dialog.value
  const id = current.value
  if (!id || !selected || busy.value) return
  busy.value = true
  request++
  selectedId.value = ''
  loading.value = false
  formError.value = ''
  const path = devicePath(id)
  try {
    if (selected.mode === 'policy') {
      if (draft.lead == null || !Number.isInteger(draft.lead) || draft.lead < 3600 || draft.lead > 82800) {
        throw new Error('请填写 3,600 至 82,800 秒的整数')
      }
      await api(path + '/rotation-policy', 'PATCH', {
        enabled: draft.enabled, renew_before_seconds: draft.lead, expected_version: draft.version,
      })
      message.success('设备轮换策略已保存')
    } else {
      const result = selected.mode === 'start'
        ? await api<{ operation: DeviceOperation }>(path + '/rotate', 'POST', {
          expected_generation: selected.generation, idempotency_key: selected.key,
        })
        : await api<{ operation: DeviceOperation }>(path + '/rotation/' + encodeURIComponent(selected.id) + '/actions', 'POST', {
          action: selected.mode,
        })
      message.success(selected.mode === 'cancel' ? '轮换操作已取消' : '轮换请求已受理，可在记录中查看进度')
      details.value = result.operation.id
    }
    dialog.value = undefined
  } catch (error) {
    formError.value = error instanceof Error ? error.message : '操作未完成，请重试'
    if (!(error instanceof ApiError) || error.status !== 409) return
    formError.value += '。请关闭此窗口，查看刷新后的状态再操作。'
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
  request++
  clearInterval(timer)
})
</script>

<template>
  <div class="rotation-stack">
    <section class="table-panel" :aria-busy="loading">
      <div class="section-bar">
        <a-select v-model:value="current" aria-label="轮换设备" placeholder="选择设备" :options="options" :disabled="busy"
          class="device-select" show-search option-filter-prop="label" />
        <a-space wrap>
          <a-button :loading="loading" :disabled="!current || busy" @click="load()">刷新</a-button>
          <a-button v-if="canConfigure && info" :disabled="busy || Boolean(issue)" @click="open('policy')">自动策略</a-button>
          <a-button v-if="canConfigure && info" type="primary" :disabled="busy || active || !info.fingerprint || Boolean(issue)" @click="open('start')">立即轮换</a-button>
        </a-space>
      </div>
      <a-alert v-if="issue" :message="issue" type="error" show-icon />
      <p v-if="!devices.length">注册设备后可查看它的证书和轮换记录。</p>
      <a-spin v-if="!info && loading" />
      <a-descriptions v-if="info" :column="{ xs: 1, sm: 2 }" size="small" bordered>
        <a-descriptions-item label="当前代次">{{ info.generation || '尚未签发' }}</a-descriptions-item>
        <a-descriptions-item label="证书到期">{{ seconds(info.expires_at) }}</a-descriptions-item>
        <a-descriptions-item label="控制连接">{{ picked?.online ? '在线' : '离线' }}</a-descriptions-item>
        <a-descriptions-item label="自动策略">{{ info.policy.enabled ? '到期前 ' + info.policy.renew_before_seconds.toLocaleString('zh-CN') + ' 秒轮换' : '仅手动轮换' }}</a-descriptions-item>
        <a-descriptions-item label="指纹"><code>{{ info.fingerprint || '—' }}</code></a-descriptions-item>
      </a-descriptions>
    </section>
    <section v-if="info" class="table-panel">
      <h2>设备轮换记录</h2>
      <vxe-table :data="info.operations" stripe :row-config="{ keyField: 'id' }" empty-text="该设备暂无轮换记录">
        <vxe-column title="触发" width="88"><template #default="{ row }">{{ row.source === 'automatic' ? '自动' : '手动' }}</template></vxe-column>
        <vxe-column title="代次" width="105"><template #default="{ row }">{{ row.expected_generation }} → {{ row.target_generation }}</template></vxe-column>
        <vxe-column title="阶段" min-width="125"><template #default="{ row }"><a-tag :color="stateColor(row.status)">{{ stateLabel(row.status) }}</a-tag></template></vxe-column>
        <vxe-column title="更新时间（北京时间）" min-width="185"><template #default="{ row }">{{ seconds(row.updated_at) }}</template></vxe-column>
        <vxe-column title="操作" min-width="135">
          <template #default="{ row }">
            <a-button type="link" @click="details = row.id">详情</a-button>
            <a-button v-if="canConfigure && row.can_cancel" type="link" danger :disabled="busy || Boolean(issue)" @click="openAction('cancel', row)">取消</a-button>
            <a-button v-if="canConfigure && row.can_retry" type="link" :disabled="busy || Boolean(issue)" @click="openAction('retry', row)">重试</a-button>
          </template>
        </vxe-column>
      </vxe-table>
    </section>
    <a-modal :open="Boolean(dialog)" :title="title" :ok-text="dialog?.mode === 'policy' ? '保存策略' : '确认操作'" :confirm-loading="busy"
      :cancel-button-props="{ disabled: busy }" :keyboard="!busy" :closable="!busy" :mask-closable="false" @ok="submit" @cancel="dialog = undefined">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form v-if="dialog?.mode === 'policy'" :model="draft" layout="vertical" @finish="submit">
        <a-form-item><Checkbox v-model:checked="draft.enabled">启用自动轮换</Checkbox></a-form-item>
        <a-form-item label="到期前多久开始（秒）" extra="范围 3,600–82,800 秒。关闭后仍会拒绝已过期证书。">
          <a-input-number v-model:value="draft.lead" aria-label="到期前多久开始，单位秒" :min="3600" :max="82800" :precision="0" />
        </a-form-item>
      </a-form>
      <p v-else-if="dialog?.mode === 'start'">{{ picked?.label }} 将在设备本机生成新私钥。轮换可能重建控制连接；离线设备须在操作期限内上线。</p>
      <p v-else-if="dialog?.mode === 'cancel'">将停止该轮换操作，当前证书保持有效。</p>
      <p v-else>服务端将确认当前代次和操作期限后开始重试。</p>
    </a-modal>
    <a-modal :open="Boolean(operation)" title="设备轮换详情" :footer="null" @cancel="details = undefined">
      <a-descriptions v-if="operation" :column="1" size="small" bordered>
        <a-descriptions-item label="操作 ID">{{ operation.id }}</a-descriptions-item>
        <a-descriptions-item label="阶段">{{ stateLabel(operation.status) }}</a-descriptions-item>
        <a-descriptions-item label="旧 / 候选指纹">{{ brief(operation.old_fingerprint) }} / {{ brief(operation.candidate_fingerprint) }}</a-descriptions-item>
        <a-descriptions-item label="发起">{{ seconds(operation.created_at) }}</a-descriptions-item>
        <a-descriptions-item label="截止">{{ seconds(operation.deadline) }}</a-descriptions-item>
        <a-descriptions-item label="旧证排空期限">{{ seconds(operation.drain_until) }}</a-descriptions-item>
        <a-descriptions-item v-if="operation.error" label="错误">{{ operation.error }}</a-descriptions-item>
      </a-descriptions>
    </a-modal>
  </div>
</template>

<style scoped>
.rotation-stack { display: grid; gap: 16px; }
.section-bar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 12px; }
.device-select { width: min(320px, 100%); }
h2 { margin: 0 0 12px; font-size: 16px; }
.ant-alert { margin-bottom: 12px; }
:deep(.ant-descriptions-item-content) { overflow-wrap: anywhere; }
</style>
