<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, api, type Device } from '../api'
import { useConsole } from '../store'
import { credentialApi } from './credential-api'

type Access = { enabled: boolean; revoked: boolean; revision: string }
const props = defineProps<{ device: Device }>()
const consoleState = useConsole()
const canConfigure = computed(() => consoleState.can('devices.configure'))
const emit = defineEmits<{ close: []; changed: [] }>()
const request = new AbortController()
const path = '/devices/' + encodeURIComponent(props.device.id) + '/access'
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
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取设备接入状态失败'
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
  error.value = ''
  try {
    access.value = await credentialApi<Access>(path, 'PATCH', {
      enabled: !current.enabled, expected_revision: current.revision, password: password.value,
    }, request.signal)
    request.signal.throwIfAborted()
    message.success(access.value.enabled ? '设备接入已恢复' : '设备接入已暂停')
    emit('changed')
  } catch (reason) {
    if (request.signal.aborted) return
    conflict.value = reason instanceof ApiError && reason.status === 409
    error.value = conflict.value ? '设备接入状态已变化，请重新读取。'
      : reason instanceof Error ? reason.message : '更新设备接入状态失败'
  } finally {
    password.value = ''
    busy.value = false
  }
}

onMounted(read)
onUnmounted(() => request.abort())
watch(canConfigure, allowed => { if (!allowed) password.value = '' })
</script>

<template>
  <a-modal :open="true" :title="`设备接入 · ${device.label}`" :footer="null" :closable="!busy"
    :keyboard="!busy" :mask-closable="false" @cancel="!busy && emit('close')">
    <a-alert v-if="error" type="error" :message="error" show-icon />
    <a-spin :spinning="loading">
      <p v-if="access" class="device-access-status">接入状态
        <a-tag v-if="access.revoked" color="red">凭据已吊销</a-tag>
        <a-tag v-else :color="access.enabled ? 'green' : 'orange'">{{ access.enabled ? '允许接入' : '接入已暂停' }}</a-tag>
      </p>
      <a-form v-if="access && !access.revoked && canConfigure" :model="{ password }" layout="vertical" @finish="toggle">
        <a-form-item label="当前账号密码" name="password" html-for="device-access-confirm" required>
          <a-input-password id="device-access-confirm" v-model:value="password" autocomplete="current-password" :disabled="busy || loading" />
        </a-form-item>
        <a-button type="primary" html-type="submit" :danger="access.enabled" :loading="busy" :disabled="conflict || loading">
          {{ access.enabled ? '暂停设备接入' : '恢复设备接入' }}
        </a-button>
      </a-form>
      <a-button v-if="conflict || (!access && !loading)" :disabled="busy" @click="read">重新读取</a-button>
    </a-spin>
  </a-modal>
</template>

<style scoped>
.device-access-status { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block: 12px; }
</style>
