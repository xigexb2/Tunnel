<script setup lang="ts">
import { onUnmounted, ref } from 'vue'
import { ApiError, apiAttachment, consoleSessionSignal } from '../../api'
import { credentialAttachment } from '../../accounts/credential-api'
import type { Verification } from '../../accounts/verification'
import IdentityConfirmationDialog from '../../accounts/IdentityConfirmationDialog.vue'
import type { PublicDomainCertificate } from '../public-api'

const props = defineProps<{ host: string; certificate: PublicDomainCertificate; historical?: boolean; disabled: boolean }>()
const emit = defineEmits<{ busy: [value: boolean]; refresh: [] }>()
const scope = new AbortController()
const verifying = ref(false)
const downloading = ref(false)
const error = ref('')
const confirmError = ref('')
const path = '/public-domain-certificates/'

function confirm() {
  error.value = ''
  confirmError.value = ''
  verifying.value = true
}

async function download(verification?: Verification) {
  if (props.disabled || downloading.value || scope.signal.aborted) return
  const signal = AbortSignal.any([scope.signal, consoleSessionSignal()])
  const input = { host: props.host, fingerprint: props.certificate.fingerprint, historical: props.historical }
  downloading.value = true
  error.value = ''
  confirmError.value = ''
  emit('busy', true)
  try {
    const file = verification
      ? await credentialAttachment(path + 'private-key', { ...input, ...verification }, signal)
      : await apiAttachment(path + 'fullchain', 'POST', input, signal)
    signal.throwIfAborted()
    if (!file.size || file.type !== 'application/octet-stream') throw new Error('服务端未返回有效的证书文件')
    verifying.value = false
    const link = document.createElement('a')
    const url = URL.createObjectURL(file)
    link.href = url
    link.download = verification ? 'privkey.key' : 'fullchain.pem'
    try {
      link.click()
    } finally {
      window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    }
  } catch (reason) {
    if (signal.aborted) return
    if (reason instanceof ApiError && (reason.status === 404 || reason.status === 409)) {
      verifying.value = false
      error.value = '证书已更新或移除，请刷新后重新选择。'
      emit('refresh')
    } else {
      const text = reason instanceof Error ? reason.message : '文件下载失败，请稍后重试'
      if (verification) confirmError.value = text
      else error.value = text
    }
  } finally {
    downloading.value = false
    emit('busy', false)
  }
}

onUnmounted(() => {
  scope.abort()
  if (downloading.value) emit('busy', false)
})
</script>

<template>
  <div class="download">
    <a-button :disabled="disabled || verifying" :loading="downloading && !verifying" @click="download()">下载完整证书链</a-button>
    <a-button :disabled="disabled || verifying" @click="confirm">下载私钥</a-button>
    <a-alert v-if="error" type="warning" :message="error" show-icon />
    <IdentityConfirmationDialog v-if="verifying" title="确认下载证书私钥" confirm-text="验证并下载" danger
      :busy="downloading" :error="confirmError" @confirm="download" @cancel="verifying = false">
      <p>将下载 {{ host }} 的{{ historical ? '历史' : '当前' }}证书私钥。请妥善保管，勿通过聊天或邮件发送。</p>
      <p>SHA-256 指纹 <code>{{ certificate.fingerprint }}</code></p>
    </IdentityConfirmationDialog>
  </div>
</template>

<style scoped>
.download { display: flex; flex-wrap: wrap; gap: 10px; margin-block-start: 12px; }
code { overflow-wrap: anywhere; font-size: 12px; }
</style>
