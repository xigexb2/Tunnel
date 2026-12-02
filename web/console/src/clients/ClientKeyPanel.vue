<script setup lang="ts">
import { onUnmounted, ref } from 'vue'
import { api, type Client, type ClientKey } from '../api'

const props = defineProps<{ client: Pick<Client, 'id' | 'label'> }>()
const request = new AbortController()
const clientKey = ref('')
const error = ref('')
const copyStatus = ref('')
const loading = ref(false)

async function revealKey() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  copyStatus.value = ''
  try {
    const result = await api<ClientKey>(`/clients/${encodeURIComponent(props.client.id)}/key`, 'POST', undefined, request.signal)
    if (!request.signal.aborted) clientKey.value = result.client_key
  } catch (reason) {
    if (!request.signal.aborted) {
      error.value = reason instanceof Error ? reason.message : '读取客户端 key 失败'
    }
  } finally {
    loading.value = false
  }
}

function hideKey() {
  clientKey.value = ''
  copyStatus.value = ''
}

onUnmounted(() => {
  request.abort()
  hideKey()
})

async function copyKey() {
  const key = clientKey.value
  if (!key) return
  try {
    await navigator.clipboard.writeText(key)
    if (clientKey.value === key) copyStatus.value = '已复制客户端 key'
  } catch {
    if (clientKey.value === key) copyStatus.value = '无法自动复制，请选中文本后手动复制'
  }
}
</script>

<template>
  <section aria-label="客户端 key">
    <p class="key-description">启动或迁移客户端时，请配置服务器地址、客户根 CA 公共证书和客户端 key。</p>
    <a-alert v-if="error" type="error" :message="error" show-icon />
    <code v-if="clientKey" class="key-value" aria-label="完整客户端 key">{{ clientKey }}</code>
    <div class="key-actions">
      <a-button :type="clientKey ? 'default' : 'primary'" :loading="loading" :aria-expanded="Boolean(clientKey)"
        @click="clientKey ? hideKey() : revealKey()">{{ clientKey ? '隐藏客户端 key' : '显示客户端 key' }}</a-button>
      <a-button v-if="clientKey" type="primary" @click="copyKey">复制客户端 key</a-button>
      <span role="status">{{ copyStatus }}</span>
    </div>
  </section>
</template>

<style scoped>
.key-description { color: var(--console-muted); }
.key-value {
  display: block;
  padding: 12px 14px;
  border: 1px solid var(--console-border);
  border-radius: 8px;
  background: var(--console-surface-muted);
  color: var(--console-text);
  overflow-wrap: anywhere;
  cursor: default;
  caret-color: transparent;
}
.key-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin: 12px 0 0;
}
</style>
