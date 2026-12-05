<script setup lang="ts">
import { onUnmounted, ref } from 'vue'
import { ApiError, apiAttachment, consoleSessionSignal, type Client } from '../api'
import { credentialAttachment } from '../accounts/credential-api'
import IdentityConfirmationDialog from '../accounts/IdentityConfirmationDialog.vue'
import type { Verification } from '../accounts/verification'

const props = defineProps<{ client: Pick<Client, 'id' | 'label'> }>()
const lifetime = new AbortController()
const busy = ref(false)
const confirmation = ref(false)
const error = ref('')
const confirmError = ref('')

async function download(verification?: Verification) {
  if (busy.value) return
  const path = '/clients/' + encodeURIComponent(props.client.id) + '/certificate'
  const signal = AbortSignal.any([lifetime.signal, consoleSessionSignal()])
  busy.value = true
  error.value = ''
  confirmError.value = ''
  try {
    const file = verification === undefined
      ? await apiAttachment(path, 'POST', {}, signal)
      : await credentialAttachment(path, verification, signal)
    signal.throwIfAborted()
    if (file.type !== 'application/zip') throw new Error('服务未返回客户端证书 ZIP，请稍后重试')
    confirmation.value = false
    const label = props.client.label.replace(/[<>:"/\\|?*\p{Cc}]/gu, '-').trim() || 'client'
    const url = URL.createObjectURL(file)
    const link = document.createElement('a')
    link.href = url
    link.download = `${label}-certificate.zip`
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  } catch (reason) {
    if (signal.aborted) return
    if (reason instanceof ApiError && reason.status === 428 && verification === undefined) {
      confirmation.value = true
      return
    }
    const message = reason instanceof Error ? reason.message : '下载客户端证书失败，请重试'
    if (reason instanceof ApiError && reason.status === 404) {
      confirmation.value = false
      error.value = message
    } else if (verification !== undefined) confirmError.value = message
    else error.value = message
  } finally {
    busy.value = false
  }
}

function closeConfirmation() {
  confirmation.value = false
  confirmError.value = ''
}

onUnmounted(() => lifetime.abort())
</script>

<template>
  <div class="client-certificate-download">
    <a-button :loading="busy && !confirmation" :disabled="confirmation" @click="download()">下载客户端证书</a-button>
    <a-alert v-if="error" class="certificate-download-error" type="warning" :message="error" show-icon />
    <IdentityConfirmationDialog v-if="confirmation" title="确认下载客户端证书"
      confirm-text="验证并下载" :busy="busy" :error="confirmError" @confirm="download" @cancel="closeConfirmation">
      <p>压缩包里有客户端私钥，请妥善保管。</p>
    </IdentityConfirmationDialog>
  </div>
</template>

<style scoped>
.certificate-download-error { margin-block-start: 8px; }
</style>
