<script setup lang="ts">
import { onUnmounted, ref } from 'vue'
import { ApiError, apiAttachment, consoleSessionSignal, type Client } from '../api'
import { credentialAttachment } from '../accounts/credential-api'
import IdentityConfirmationDialog from '../accounts/IdentityConfirmationDialog.vue'
import type { Verification } from '../accounts/verification'

const props = defineProps<{ client: Pick<Client, 'id' | 'label'>; canRecover?: boolean }>()
const lifetime = new AbortController()
const busy = ref(false)
const confirmation = ref<'download' | 'recover' | null>(null)
const error = ref('')
const confirmError = ref('')
const recovered = ref(false)

async function download(verification?: Verification) {
  if (busy.value) return
  const recovery = confirmation.value === 'recover'
  const path = `/clients/${encodeURIComponent(props.client.id)}/certificate${recovery ? '/recover' : ''}`
  const signal = AbortSignal.any([lifetime.signal, consoleSessionSignal()])
  busy.value = true
  error.value = ''
  confirmError.value = ''
  recovered.value = false
  try {
    const file = verification === undefined
      ? await apiAttachment(path, 'POST', {}, signal)
      : await credentialAttachment(path, verification, signal)
    signal.throwIfAborted()
    if (file.type !== 'application/zip') throw new Error('服务未返回客户端证书 ZIP，请稍后重试')
    confirmation.value = null
    const label = props.client.label.replace(/[<>:"/\\|?*\p{Cc}]/gu, '-').trim() || 'client'
    const url = URL.createObjectURL(file)
    const link = document.createElement('a')
    link.href = url
    link.download = `${label}-certificate.zip`
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    recovered.value = recovery
  } catch (reason) {
    if (signal.aborted) return
    if (reason instanceof ApiError && reason.status === 428 && verification === undefined) {
      confirmation.value = 'download'
      return
    }
    const message = reason instanceof Error ? reason.message : '下载客户端证书失败，请重试'
    if (reason instanceof ApiError && (reason.status === 404 || (recovery && reason.status === 409))) {
      confirmation.value = null
      error.value = message
    } else if (verification !== undefined) confirmError.value = message
    else error.value = message
  } finally {
    busy.value = false
  }
}

function closeConfirmation() {
  confirmation.value = null
  confirmError.value = ''
}

onUnmounted(() => lifetime.abort())
</script>

<template>
  <div class="client-certificate-download">
    <a-space wrap>
      <a-button :loading="busy && !confirmation" :disabled="!!confirmation" @click="download()">下载客户端证书</a-button>
      <a-button v-if="canRecover" :disabled="busy || !!confirmation" @click="confirmation = 'recover'">恢复过期证书</a-button>
    </a-space>
    <a-alert v-if="error" class="certificate-download-error" type="warning" :message="error" show-icon />
    <a-alert v-if="recovered" class="certificate-download-error" type="success"
      message="已下载恢复包。将新证书部署到原客户端并重新加载配置，设备连通后完成恢复。" show-icon />
    <IdentityConfirmationDialog v-if="confirmation" :title="confirmation === 'recover' ? '恢复过期客户端证书' : '确认下载客户端证书'"
      :confirm-text="confirmation === 'recover' ? '验证并签发' : '验证并下载'" :busy="busy" :error="confirmError" @confirm="download" @cancel="closeConfirmation">
      <p v-if="confirmation === 'recover'">仅已过期的设备证书可恢复。新证书在原客户端通过双向认证后生效，沿用原设备和业务映射。</p>
      <p>压缩包里有客户端私钥，请妥善保管。</p>
    </IdentityConfirmationDialog>
  </div>
</template>

<style scoped>
.certificate-download-error { margin-block-start: 8px; }
</style>
