<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, useId, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, api, type Client } from '../api'
import { useConsole } from '../store'
import { credentialApi } from './credential-api'

type Access = { enabled: boolean; revoked: boolean; revision: string }
const props = defineProps<{ device: Client }>()
const consoleState = useConsole()
const canConfigure = computed(() => consoleState.can('clients.configure'))
const emit = defineEmits<{ saving: [value: boolean]; changed: [] }>()
const request = new AbortController()
const path = '/clients/' + encodeURIComponent(props.device.id) + '/access'
const passwordId = 'client-access-password-' + useId()
const access = ref<Access>()
const password = ref('')
const loading = ref(false)
const busy = ref(false)
const error = ref('')
const conflict = ref(false)

async function read() {
  loading.value = true
  error.value = ''
  try {
    access.value = await api<Access>(path, 'GET', undefined, request.signal)
    conflict.value = false
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取客户端接入状态失败'
  } finally { loading.value = false }
}

async function toggle() {
  const current = access.value
  if (!current || current.revoked || !canConfigure.value || busy.value || conflict.value) return
  if (!password.value) {
    error.value = '请输入当前账号密码确认操作。'
    return
  }
  busy.value = true
  emit('saving', true)
  error.value = ''
  try {
    access.value = await credentialApi<Access>(path, 'PATCH', {
      enabled: !current.enabled, expected_revision: current.revision, password: password.value,
    }, request.signal)
    request.signal.throwIfAborted()
    message.success(access.value.enabled ? '客户端接入已恢复' : '客户端接入已暂停')
    emit('changed')
  } catch (reason) {
    if (request.signal.aborted) return
    conflict.value = reason instanceof ApiError && reason.status === 409
    error.value = conflict.value ? '客户端接入状态已变化，请重新读取。'
      : reason instanceof Error ? reason.message : '更新客户端接入状态失败'
  } finally {
    password.value = ''
    busy.value = false
    emit('saving', false)
  }
}

onMounted(read)
onUnmounted(() => {
  request.abort()
  password.value = ''
})
watch(canConfigure, allowed => { if (!allowed) password.value = '' })
</script>

<template>
  <section aria-label="客户端接入管理">
    <a-alert v-if="error" type="error" :message="error" show-icon class="device-access-error" />
    <a-spin :spinning="loading">
      <div v-if="access" class="device-access-status">
        <span>接入状态</span>
        <a-tag v-if="access.revoked" color="error">凭据已吊销</a-tag>
        <a-tag v-else :color="access.enabled ? 'success' : 'warning'">{{ access.enabled ? '允许接入' : '接入已暂停' }}</a-tag>
      </div>
      <a-form v-if="access && !access.revoked && canConfigure" :model="{ password }" layout="vertical" @finish="toggle">
        <a-form-item label="当前账号密码" name="password" :html-for="passwordId" class="device-access-password"
          :rules="[{ required: true, message: '请输入当前账号密码确认操作。' }]">
          <a-input-password :id="passwordId" v-model:value="password" autocomplete="current-password" :disabled="busy || loading" />
        </a-form-item>
        <div class="device-access-actions">
          <a-button type="primary" html-type="submit" :danger="access.enabled" :loading="busy" :disabled="conflict || loading">
            {{ access.enabled ? '暂停客户端接入' : '恢复客户端接入' }}
          </a-button>
          <a-button v-if="conflict" :disabled="busy || loading" @click="read">重新读取</a-button>
        </div>
      </a-form>
      <div v-else-if="conflict || (!access && !loading)" class="device-access-actions">
        <a-button :disabled="busy || loading" @click="read">重新读取</a-button>
      </div>
    </a-spin>
  </section>
</template>

<style scoped>
.device-access-error { margin-block-end: 16px; }

.device-access-status {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px 12px;
  padding: 12px 16px;
  margin-block-end: 20px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface-muted);
  color: var(--console-muted);
}

.device-access-status :deep(.ant-tag) { margin-inline-end: 0; }

.device-access-password { max-inline-size: 400px; margin-block-end: 20px; }

.device-access-actions { display: flex; flex-wrap: wrap; gap: 8px 12px; }

@media (max-width: 767px) {
  .device-access-password { max-inline-size: none; }
  .device-access-password :deep(.ant-input) { font-size: 16px; }
  .device-access-actions .ant-btn { min-block-size: 44px; }
}
</style>
