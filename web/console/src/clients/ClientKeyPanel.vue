<script setup lang="ts">
import { onUnmounted, ref } from 'vue'
import { api, ApiError, type Client, type ClientKey } from '../api'
import ClientKeyEditor from './ClientKeyEditor.vue'

const props = defineProps<{ client: Pick<Client, 'id' | 'label'>; editable?: boolean }>()
const request = new AbortController()
const clientKey = ref('')
const error = ref('')
const copyStatus = ref('')
const loading = ref(false)
const editing = ref(false)
const updated = ref(false)

async function revealKey() {
  if (loading.value || editing.value) return
  loading.value = true
  error.value = ''
  copyStatus.value = ''
  try {
    const result = await api<ClientKey>(`/clients/${encodeURIComponent(props.client.id)}/key`, 'POST', undefined, request.signal)
    if (!request.signal.aborted) clientKey.value = result.client_key
  } catch (reason) {
    if (!request.signal.aborted) {
      error.value = reason instanceof ApiError ? reason.message : '读取客户端密钥失败'
    }
  } finally {
    loading.value = false
  }
}

function hideKey() {
  clientKey.value = ''
  copyStatus.value = ''
}

/** 打开编辑前清除已显示的旧密钥，避免与待保存值混淆。 */
function openEditor() {
  if (!props.editable || loading.value) return
  hideKey()
  error.value = ''
  updated.value = false
  editing.value = true
}

/** 保存后恢复密钥面板，仍需主动点击显示才能读取完整密钥。 */
function saved() {
  editing.value = false
  updated.value = true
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
    if (clientKey.value === key) copyStatus.value = '已复制客户端密钥'
  } catch {
    if (clientKey.value === key) copyStatus.value = '无法自动复制，请选中文本后手动复制'
  }
}
</script>

<template>
  <section aria-label="客户端密钥">
    <p class="key-description">解压证书包，配置服务器地址、证书文件和客户端密钥。</p>
    <a-alert v-if="error" type="error" :message="error" show-icon />
    <a-alert v-if="updated" type="success" message="客户端密钥已更新。请同步修改客户端配置中的 client_key。" show-icon />
    <code v-if="clientKey" class="key-value" aria-label="完整客户端密钥">{{ clientKey }}</code>
    <div class="key-actions">
      <a-button :type="clientKey ? 'default' : 'primary'" :loading="loading" :disabled="editing" :aria-expanded="Boolean(clientKey)"
        @click="clientKey ? hideKey() : revealKey()">{{ clientKey ? '隐藏客户端密钥' : '显示客户端密钥' }}</a-button>
      <a-button v-if="clientKey" type="primary" @click="copyKey">复制客户端密钥</a-button>
      <a-button v-if="editable" :disabled="loading || editing" @click="openEditor">编辑客户端密钥</a-button>
      <span role="status">{{ copyStatus }}</span>
    </div>
    <ClientKeyEditor v-if="editable && editing" :client="client" @saved="saved" @close="editing = false" />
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
