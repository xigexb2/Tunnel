<script setup lang="ts">
import { ref, watch } from 'vue'
import { api } from '../../api'
import type { PublicDomainCertificate } from '../public-api'
import CertificateDownload from './CertificateDownload.vue'

const props = defineProps<{ host: string; busy: boolean; active: boolean; current?: string }>()
const emit = defineEmits<{ busy: [value: boolean] }>()
const entries = ref<PublicDomainCertificate[]>([])
const loading = ref(false)
const revision = ref(0)
const error = ref('')
const time = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' })

watch([() => props.active, () => props.host, () => props.current, revision], async ([active, host], _, cleanup) => {
  if (!active) return
  const request = new AbortController()
  cleanup(() => request.abort())
  loading.value = true
  error.value = ''
  try {
    const path = '/public-domains/' + encodeURIComponent(host) + '/certificate/history'
    const rows = await api<PublicDomainCertificate[]>(path, 'GET', undefined, request.signal)
    if (!request.signal.aborted) entries.value = rows.slice(0, 5)
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取证书历史失败'
  } finally {
    if (!request.signal.aborted) loading.value = false
  }
}, { immediate: true })
</script>

<template>
  <section class="history" :aria-busy="loading" aria-label="历史证书">
    <div class="history-heading">
      <span>保留最近 5 份历史证书，仅供下载。业务路由使用当前有效证书。</span>
      <a-button :disabled="busy" :loading="loading" @click="revision++">刷新</a-button>
    </div>
    <a-alert v-if="error" :message="error" type="warning" show-icon />
    <p v-else-if="!loading && !entries.length" class="compact-empty">暂无历史证书</p>
    <article v-for="entry in entries" :key="entry.fingerprint">
      <div>入库时间 {{ time.format(entry.uploaded_at * 1000) }}</div>
      <div>有效期至 {{ time.format(entry.expires_at * 1000) }}</div>
      <div>SHA-256 指纹 <code>{{ entry.fingerprint }}</code></div>
      <CertificateDownload :host="host" :certificate="entry" historical :disabled="busy || loading || !!error"
        @busy="emit('busy', $event)" @refresh="revision++" />
    </article>
  </section>
</template>

<style scoped>
.history { display: grid; gap: 12px; }
.history-heading { display: flex; align-items: center; gap: 12px; justify-content: space-between; color: var(--console-muted); }
article { min-width: 0; padding: 14px; border: 1px solid var(--console-border); border-radius: 10px; line-height: 1.8; }
code { font-size: 12px; overflow-wrap: anywhere; }
</style>
