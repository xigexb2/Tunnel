<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { api, type Client, type ClientKey } from '../api'

const props = defineProps<{ client: Pick<Client, 'id' | 'label'> }>()
const request = new AbortController()
const clientKey = ref('')
const error = ref('')
const copyStatus = ref('')
const loading = ref(false)

async function loadKey() {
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

onMounted(loadKey)

onUnmounted(() => {
  request.abort()
  clientKey.value = ''
})

async function copyKey() {
  try {
    await navigator.clipboard.writeText(clientKey.value)
    copyStatus.value = '已复制客户端 key'
  } catch {
    copyStatus.value = '无法自动复制，请选中客户端 key 手动复制'
  }
}
</script>

<template>
  <section aria-label="客户端 key">
    <a-alert v-if="error" type="error" :message="error" show-icon>
      <template #action><a-button size="small" @click="loadKey">重试</a-button></template>
    </a-alert>
    <p v-else-if="loading" role="status">正在读取客户端 key…</p>
    <template v-else>
      <p>启动或迁移客户端时，配置服务器地址、客户根 CA 公共证书和此 key。连接成功后由服务器自动签发业务证书。</p>
      <a-textarea :value="clientKey" aria-label="完整客户端 key" :rows="2" readonly
        autocomplete="off" spellcheck="false" />
      <p class="key-actions">
        <a-button type="primary" @click="copyKey">复制客户端 key</a-button>
        <span role="status">{{ copyStatus }}</span>
      </p>
    </template>
  </section>
</template>

<style scoped>
.key-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin: 12px 0 0;
}
</style>
