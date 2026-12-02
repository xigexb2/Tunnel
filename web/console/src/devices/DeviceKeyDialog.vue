<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { api, type Device, type DeviceKey } from '../api'

const props = defineProps<{ device: Device }>()
const emit = defineEmits<{ close: [] }>()
const request = new AbortController()
const deviceKey = ref('')
const error = ref('')
const copyStatus = ref('')
const loading = ref(true)

onMounted(async () => {
  try {
    const result = await api<DeviceKey>(`/devices/${props.device.id}/key`, 'POST', undefined, request.signal)
    if (!request.signal.aborted) deviceKey.value = result.device_key
  } catch (reason) {
    if (!request.signal.aborted) {
      error.value = reason instanceof Error ? reason.message : '读取设备 key 失败'
    }
  } finally {
    loading.value = false
  }
})

onUnmounted(() => {
  request.abort()
  deviceKey.value = ''
})

async function copyKey() {
  try {
    await navigator.clipboard.writeText(deviceKey.value)
    copyStatus.value = '已复制设备 key'
  } catch {
    copyStatus.value = '无法自动复制，请选中设备 key 手动复制'
  }
}
</script>

<template>
  <a-modal :open="true" title="设备 key" :footer="null" @cancel="emit('close')">
    <p class="key-device">{{ device.label }} · <code>{{ device.id }}</code></p>
    <a-alert v-if="error" type="error" :message="error" show-icon />
    <p v-else-if="loading" role="status">正在读取设备 key…</p>
    <template v-else>
      <p>迁移客户端时，使用当前设备 key、服务器地址和 CA 证书接入。</p>
      <a-textarea :value="deviceKey" aria-label="完整设备 key" :rows="2" readonly
        autocomplete="off" spellcheck="false" />
      <p class="key-actions">
        <a-button type="primary" @click="copyKey">复制设备 key</a-button>
        <span role="status">{{ copyStatus }}</span>
      </p>
    </template>
  </a-modal>
</template>

<style scoped>
.key-device { overflow-wrap: anywhere; }
.key-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin: 12px 0 0;
}
</style>
