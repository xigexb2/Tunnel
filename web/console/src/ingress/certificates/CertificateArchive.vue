<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError, consoleSessionSignal } from '../../api'
import { credentialAttachment } from '../../accounts/credential-api'
import IdentityConfirmationDialog from '../../accounts/IdentityConfirmationDialog.vue'
import type { Verification } from '../../accounts/verification'
import type { PublicCertificate } from './certificate-api'

const props = defineProps<{ certificate: PublicCertificate }>()
const emit = defineEmits<{ close: []; refresh: [] }>()
const scope = new AbortController()
const busy = ref(false)
const error = ref('')

async function download(verification: Verification) {
  const { id, fingerprint, downloadable } = props.certificate
  if (!downloadable || !fingerprint || busy.value) return
  const signal = AbortSignal.any([scope.signal, consoleSessionSignal()])
  busy.value = true
  error.value = ''
  try {
    // 指纹绑定用户确认的版本。压缩包按已签发的主域名命名，证书显示名可独立修改。
    const archive = await credentialAttachment(`/public-certificates/${encodeURIComponent(id)}/download`,
      { fingerprint, ...verification }, signal)
    signal.throwIfAborted()
    if (!(archive instanceof File) || !archive.size || archive.type !== 'application/gzip'
      || !archive.name.endsWith('.tar.gz')) throw new Error('服务端未返回有效的 SSL证书压缩包，请稍后重试。')
    const link = document.createElement('a')
    const url = URL.createObjectURL(archive)
    try {
      link.href = url
      link.download = archive.name
      link.click()
    } finally {
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    }
    emit('close')
  } catch (reason) {
    if (signal.aborted) return
    if (reason instanceof ApiError && (reason.status === 404 || reason.status === 409)) {
      message.warning('证书已更新或移除，请重新选择要下载的证书。')
      emit('close')
      emit('refresh')
    } else error.value = reason instanceof Error ? reason.message : '下载SSL证书失败，请稍后重试。'
  } finally {
    busy.value = false
  }
}

onBeforeUnmount(() => scope.abort())
</script>

<template>
  <IdentityConfirmationDialog title="下载SSL证书" confirm-text="验证并下载" danger
    :busy="busy" :error="error" @confirm="download" @cancel="emit('close')">
    <p>「{{ certificate.name }}」的 tar.gz 压缩包包含完整证书链、单张证书和私钥。请妥善保管私钥。</p>
    <p>SHA-256 指纹 <code>{{ certificate.fingerprint }}</code></p>
  </IdentityConfirmationDialog>
</template>

<style scoped>
p { overflow-wrap: anywhere; }
code { font-size: 12px; }
</style>
