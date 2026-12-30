<script setup lang="ts">
import { onBeforeUnmount, ref, shallowReactive } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError } from '../../api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { uploadCertificateMaterial, type PublicCertificate } from './certificate-api'

const props = defineProps<{ certificate: PublicCertificate }>()
const emit = defineEmits<{ close: []; uploaded: []; refresh: [] }>()
// 固定用户打开抽屉时看到的版本，后台刷新不能悄悄覆盖并发修改。
const { id, revision, source } = props.certificate
const files = shallowReactive<{ chain?: File; key?: File }>({})
const busy = ref(false)
const error = ref('')
const conflict = ref(false)
const scope = new AbortController()
onBeforeUnmount(() => scope.abort())

function selectFile(event: Event, field: keyof typeof files) {
  const input = event.currentTarget as HTMLInputElement
  files[field] = input.files?.[0]
  error.value = ''
}

async function save() {
  if (busy.value || conflict.value || source !== 'manual') return
  const { chain, key } = files
  if (!chain?.size || !key?.size) {
    error.value = '请选择非空的证书链和私钥文件。'
    return
  }
  if (chain.size > 48 * 1024 || key.size > 16 * 1024) {
    error.value = '证书链最多 48 KiB，私钥最多 16 KiB。'
    return
  }
  error.value = ''
  busy.value = true
  try {
    // 只在提交时读取 PEM，私钥正文不进入表单状态。
    const [certificate, privateKey] = await Promise.all([chain.text(), key.text()])
    if (scope.signal.aborted) return
    if (!certificate.includes('-----BEGIN CERTIFICATE-----') || certificate.includes('PRIVATE KEY-----')) {
      error.value = '证书链应为 PEM 格式，且不能包含私钥。'
      return
    }
    if (!/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(privateKey)
      || privateKey.includes('ENCRYPTED') || privateKey.includes('-----BEGIN CERTIFICATE-----')) {
      error.value = '请选择单独保存的未加密 PEM 私钥。'
      return
    }
    await uploadCertificateMaterial(id, revision, certificate, privateKey, scope.signal)
    if (scope.signal.aborted) return
    files.chain = files.key = undefined
    message.success('SSL证书已上传')
    emit('uploaded')
  } catch (reason) {
    if (scope.signal.aborted) return
    if (reason instanceof ApiError && reason.status === 409) {
      conflict.value = true
      error.value = 'SSL证书已发生变化，请关闭窗口，核对最新状态后重新上传。'
      emit('refresh')
    } else {
      error.value = reason instanceof ApiError ? reason.message : '上传失败，请检查文件和网络后重试。'
    }
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <BusinessDrawer title="上传SSL证书" :description="certificate.name" :width="560" :busy="busy"
    :dirty="Boolean(files.chain || files.key)" @close="emit('close')">
    <a-alert v-if="certificate.fingerprint" type="warning" show-icon message="保存后将替换当前证书和私钥。"
      :description="certificate.domain_count ? '新证书必须覆盖所有已关联域名。' : undefined" />
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <a-form layout="vertical" :model="files" @finish="save">
      <a-form-item label="证书链（PEM）" html-for="ssl-chain" required extra="第一张为站点证书，后面依次附上中间证书。最多 48 KiB。">
        <input id="ssl-chain" type="file" accept=".pem,.crt,.cer,text/plain" :disabled="busy || conflict"
          @change="selectFile($event, 'chain')" />
      </a-form-item>
      <a-form-item label="证书私钥（PEM）" html-for="ssl-key" required extra="请选择与站点证书匹配的未加密私钥。最多 16 KiB。">
        <input id="ssl-key" type="file" accept=".pem,.key,text/plain" :disabled="busy || conflict"
          @change="selectFile($event, 'key')" />
      </a-form-item>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="busy" @click="requestClose">取消</a-button>
      <a-button type="primary" :loading="busy" :disabled="conflict || !files.chain || !files.key" @click="save">保存</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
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
