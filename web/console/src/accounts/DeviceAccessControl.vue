<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { Switch, message } from 'ant-design-vue'
import { ApiError, api, type Client } from '../api'
import { useConsole } from '../store'
import { credentialApi } from './credential-api'
import IdentityConfirmationDialog from './IdentityConfirmationDialog.vue'
import type { Verification } from './verification'

type Access = { enabled: boolean; revoked: boolean; revision: string }
type AccessChange = Pick<Access, 'enabled' | 'revision'>
const props = defineProps<{ device: Client; disabled?: boolean }>()
const consoleState = useConsole()
const canConfigure = computed(() => consoleState.can('clients.configure'))
const emit = defineEmits<{ saving: [value: boolean]; changed: [] }>()
const request = new AbortController()
const path = '/clients/' + encodeURIComponent(props.device.id) + '/access'
const access = ref<Access>()
const pending = ref<AccessChange>()
const loading = ref(false)
const busy = ref(false)
const error = ref('')
const confirmError = ref('')

async function read() {
  if (loading.value || busy.value) return
  loading.value = true
  error.value = ''
  try {
    access.value = await api<Access>(path, 'GET', undefined, request.signal)
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '加载客户端接入设置失败'
  } finally { loading.value = false }
}

function requestChange(enabled: boolean) {
  const current = access.value
  if (props.disabled || !current || current.revoked || current.enabled === enabled || !canConfigure.value
    || busy.value || loading.value || error.value || pending.value) return
  confirmError.value = ''
  pending.value = { enabled, revision: current.revision }
}

function closeConfirmation() {
  pending.value = undefined
  confirmError.value = ''
}

async function toggle(verification: Verification) {
  const change = pending.value
  if (!change || !canConfigure.value || busy.value) return
  busy.value = true
  emit('saving', true)
  confirmError.value = ''
  try {
    const saved = await credentialApi<Access>(path, 'PATCH', {
      enabled: change.enabled, expected_revision: change.revision, ...verification,
    }, request.signal)
    request.signal.throwIfAborted()
    access.value = saved
    closeConfirmation()
    message.success(saved.enabled ? '客户端接入已恢复' : '客户端接入已暂停')
    emit('changed')
  } catch (reason) {
    if (request.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      closeConfirmation()
      error.value = '客户端接入设置已更新，请刷新后重试。'
    } else {
      confirmError.value = reason instanceof Error ? reason.message : '保存客户端接入设置失败'
    }
  } finally {
    busy.value = false
    emit('saving', false)
  }
}

onMounted(read)
onUnmounted(() => request.abort())
watch(canConfigure, allowed => { if (!allowed) closeConfirmation() })
</script>

<template>
  <section aria-label="客户端接入管理">
    <a-alert v-if="error" type="error" :message="error" show-icon class="device-access-error" />
    <a-spin :spinning="loading">
      <div v-if="access" class="device-access-status">
        <div class="device-access-label">
          <span>客户端接入</span>
          <a-tag v-if="access.revoked" color="error">凭据已吊销</a-tag>
          <a-tag v-else :color="access.enabled ? 'success' : 'warning'">{{ access.enabled ? '允许接入' : '接入已暂停' }}</a-tag>
        </div>
        <Switch v-if="canConfigure && !access.revoked" :checked="access.enabled" aria-label="允许客户端接入"
          :disabled="disabled || loading || !!error" :loading="busy" @change="value => requestChange(value === true)" />
      </div>
      <div v-if="error" class="device-access-actions">
        <a-button :disabled="busy || loading" @click="read">刷新</a-button>
      </div>
    </a-spin>
    <IdentityConfirmationDialog v-if="pending" :title="pending.enabled ? '恢复客户端接入？' : '暂停客户端接入？'"
      :confirm-text="pending.enabled ? '确认恢复' : '确认暂停'" :danger="!pending.enabled" :busy="busy"
      :error="confirmError" @confirm="toggle" @cancel="closeConfirmation">
      <p v-if="pending.enabled">恢复后，客户端「{{ device.label }}」可重新连接网关。</p>
      <p v-else>暂停后，客户端「{{ device.label }}」的当前连接将断开，恢复接入前无法重连。</p>
    </IdentityConfirmationDialog>
  </section>
</template>

<style scoped>
.device-access-error { margin-block-end: 16px; }
.device-access-status {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px 12px;
  padding: 12px 16px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface-muted);
  color: var(--console-muted);
}
.device-access-label { display: flex; align-items: center; flex-wrap: wrap; gap: 8px 12px; }
.device-access-status :deep(.ant-tag) { margin-inline-end: 0; }
.device-access-actions { margin-block-start: 12px; }
@media (max-width: 767px) {
  .device-access-actions .ant-btn { min-block-size: 44px; }
}
</style>
