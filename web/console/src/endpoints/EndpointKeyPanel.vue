<script setup lang="ts">
import { onUnmounted, ref } from 'vue'
import { api, ApiError } from '../api'
import EndpointKeyEditor from './EndpointKeyEditor.vue'

const props = defineProps<{ endpoint: Pick<{ id: string; name: string }, 'id' | 'name'>; editable?: boolean }>()
const request = new AbortController()
const endpointKey = ref('')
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
    const result = await api<{ client_key: string }>(`/endpoints/${encodeURIComponent(props.endpoint.id)}/key`, 'POST', undefined, request.signal)
    if (!request.signal.aborted) endpointKey.value = result.client_key
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '读取 Endpoint 密钥失败'
  } finally {
    loading.value = false
  }
}

function hideKey() {
  endpointKey.value = ''
  copyStatus.value = ''
}

function openEditor() {
  if (!props.editable || loading.value) return
  hideKey()
  error.value = ''
  updated.value = false
  editing.value = true
}

function saved() {
  editing.value = false
  updated.value = true
}

onUnmounted(() => {
  request.abort()
  hideKey()
})

async function copyKey() {
  const key = endpointKey.value
  if (!key) return
  try {
    await navigator.clipboard.writeText(key)
    if (endpointKey.value === key) copyStatus.value = '已复制 Endpoint 密钥'
  } catch {
    if (endpointKey.value === key) copyStatus.value = '无法自动复制，请选中文本后手动复制'
  }
}
</script>

<template>
  <section aria-label="Endpoint 密钥">
    <a-alert v-if="error" type="error" :message="error" show-icon />
    <a-alert v-if="updated" type="success" message="Endpoint 密钥已更新，旧会话已关闭。请使用新配置重新连接。" show-icon />
    <code v-if="endpointKey" class="key-value" aria-label="完整 Endpoint 密钥">{{ endpointKey }}</code>
    <div class="key-actions">
      <a-button :type="endpointKey ? 'default' : 'primary'" :loading="loading" :disabled="editing" :aria-expanded="Boolean(endpointKey)"
        @click="endpointKey ? hideKey() : revealKey()">{{ endpointKey ? '隐藏 Endpoint 密钥' : '显示 Endpoint 密钥' }}</a-button>
      <a-button v-if="endpointKey" type="primary" @click="copyKey">复制 Endpoint 密钥</a-button>
      <a-button v-if="editable" :disabled="loading || editing" @click="openEditor">编辑 Endpoint 密钥</a-button>
      <span role="status">{{ copyStatus }}</span>
    </div>
    <EndpointKeyEditor v-if="editable && editing" :endpoint="endpoint" @saved="saved" @close="editing = false" />
  </section>
</template>

<style scoped>
.key-value { display: block; padding: 12px 14px; border: 1px solid var(--console-border); border-radius: 8px; background: var(--console-surface-muted); color: var(--console-text); overflow-wrap: anywhere; cursor: default; caret-color: transparent; }
.key-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 12px 0 0; }
</style>
