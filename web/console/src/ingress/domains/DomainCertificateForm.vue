<script setup lang="ts">
import { ref, watch } from 'vue'
import { removeDomainCertificate, saveDomainCertificate, type PublicDomain } from '../public-api'

const props = defineProps<{ domain: PublicDomain }>()
const emit = defineEmits<{ busy: [busy: boolean]; dirty: [value: boolean]; changed: [] }>()
const certificate = ref('')
const privateKey = ref('')
const certificateFile = ref('')
const privateKeyFile = ref('')
const busy = ref(false)
const reading = ref(false)
const confirmingRemoval = ref(false)
const error = ref('')
const maxBytes = 65536

watch(() => busy.value || reading.value, value => emit('busy', value), { flush: 'sync' })
watch(() => Boolean(certificate.value || privateKey.value), value => emit('dirty', value), { immediate: true })

async function loadFile(event: Event, kind: 'certificate' | 'privateKey') {
  const input = event.currentTarget as HTMLInputElement
  const file = input.files?.[0]
  if (!file || reading.value || busy.value) return
  const content = kind === 'certificate' ? certificate : privateKey
  const fileName = kind === 'certificate' ? certificateFile : privateKeyFile
  content.value = ''
  fileName.value = ''
  error.value = ''
  reading.value = true
  try {
    if (file.size > maxBytes) throw new Error('单个 PEM 文件不能超过 64 KiB')
    content.value = await file.text()
    fileName.value = file.name
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '读取 PEM 文件失败'
  } finally {
    input.value = ''
    reading.value = false
  }
}

async function submit(remove = false) {
  if (busy.value || reading.value) return
  busy.value = true
  error.value = ''
  try {
    if (remove) {
      await removeDomainCertificate(props.domain.host)
    } else {
      if (!certificate.value) throw new Error('请选择 PEM 证书链文件')
      if (!privateKey.value) throw new Error('请选择与证书对应的 PEM 私钥文件')
      if (!certificate.value.includes('-----BEGIN CERTIFICATE-----')) throw new Error('证书链格式不正确，请选择 PEM 证书链文件')
      if (!/-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/.test(privateKey.value)) throw new Error('私钥格式不正确，请选择与证书对应的 PEM 私钥文件')
      await saveDomainCertificate(props.domain.host, certificate.value, privateKey.value)
    }
    certificate.value = ''
    privateKey.value = ''
    certificateFile.value = ''
    privateKeyFile.value = ''
    confirmingRemoval.value = false
    emit('changed')
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : remove ? '证书移除失败' : '证书保存失败'
  } finally {
    busy.value = false
  }
}

function confirmRemoval(open: boolean) {
  if (busy.value) return
  error.value = ''
  confirmingRemoval.value = open
}
</script>

<template>
  <div class="certificate-form">
    <a-alert v-if="error && !confirmingRemoval" type="error" show-icon :message="error" />
    <a-form layout="vertical" @submit="submit()">
      <a-form-item label="证书链（PEM）" html-for="domain-certificate-chain" required>
        <input id="domain-certificate-chain" type="file" accept=".pem,.crt,.cer,text/plain" :disabled="busy || reading"
          @change="loadFile($event, 'certificate')" />
        <p v-if="certificateFile" class="file-name">{{ certificateFile }}</p>
      </a-form-item>
      <a-form-item label="证书私钥（PEM）" html-for="domain-certificate-key" required>
        <input id="domain-certificate-key" type="file" accept=".pem,.key,text/plain" :disabled="busy || reading"
          @change="loadFile($event, 'privateKey')" />
        <p v-if="privateKeyFile" class="file-name">{{ privateKeyFile }}</p>
      </a-form-item>
      <div class="certificate-actions">
        <a-button v-if="domain.certificate" danger type="text" :disabled="busy || reading" @click="confirmRemoval(true)">移除当前证书</a-button>
        <a-button type="primary" html-type="submit" :disabled="reading" :loading="busy">上传证书</a-button>
      </div>
    </a-form>
    <a-modal :open="confirmingRemoval" centered :title="`移除「${domain.host}」的业务 TLS 证书？`"
      ok-text="移除证书" cancel-text="取消" :ok-button-props="{ danger: true }" :confirm-loading="busy"
      :mask-closable="false" :keyboard="!busy" :closable="!busy" :cancel-button-props="{ disabled: busy }"
      @ok="submit(true)" @cancel="confirmRemoval(false)">
      <p>移除后依赖该证书的 WSS 入口无法接收新连接。</p>
      <a-alert v-if="error" type="error" show-icon :message="error" />
    </a-modal>
  </div>
</template>

<style scoped>
.certificate-form { display: grid; gap: 16px; }
.certificate-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 10px;
  padding-block-start: 16px;
  border-block-start: 1px solid var(--console-border);
}
.file-name { color: var(--console-muted); overflow-wrap: anywhere; font-size: 13px; margin: 8px 0 0; }
input[type='file'] { inline-size: 100%; color: var(--console-muted); }
input::file-selector-button {
  margin-inline-end: 10px;
  padding: 8px 12px;
  border: 1px solid var(--console-border);
  border-radius: 8px;
  background: var(--console-surface-muted);
  color: var(--console-text);
  font: inherit;
  cursor: pointer;
}
input:not(:disabled)::file-selector-button:hover { background: var(--console-surface); }
input:disabled::file-selector-button { cursor: not-allowed; opacity: .6; }
</style>
