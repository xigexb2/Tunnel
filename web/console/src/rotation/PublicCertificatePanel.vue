<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { api } from '../api'
import { credentialApi } from '../accounts/credential-api'
import { type RotationCapabilities, rotationBlocker } from './api'
import RotationVerificationFields from './RotationVerificationFields.vue'

const props = defineProps<{ canManage: boolean }>()

type Certificate = {
  generation: string | null
  expires_at: number | null
  loaded_at: number | null
  https_generation: string | null
  http3_generation: string | null
  last_error: 'source_unavailable' | 'candidate_invalid' | null
}

type Status = {
  https_configured: boolean
  http3_configured: boolean
  certificate: Certificate | null
}

const state = ref<Status>()
const capabilities = ref<RotationCapabilities>()
const checking = ref(false)
const submitting = ref(false)
const open = ref(false)
const password = ref('')
const code = ref('')
const error = ref('')
const submitError = ref('')
const receipt = ref('')
const expected = ref<string | null>(null)
const request = new AbortController()
let timer: number | undefined

const certificate = computed(() => state.value?.certificate)
const blocked = computed(() => rotationBlocker(capabilities.value, 'gateway_leaf'))
const canConfirm = computed(() => password.value.length > 0 && /^\d{6}$/.test(code.value))
const sourceError = computed(() => {
  if (certificate.value?.last_error === 'source_unavailable') return '无法读取服务端配置的证书或私钥。'
  if (certificate.value?.last_error === 'candidate_invalid') return '新证书未通过验证，当前证书仍在使用。'
  return ''
})

function formatted(seconds?: number | null) {
  return seconds == null ? '—' : new Date(seconds * 1000).toLocaleString('zh-CN', { hour12: false })
}

function entry(configured: boolean, generation?: string | null) {
  if (!configured) return '未配置'
  return generation ?? '尚未监听'
}

async function refresh(showError = true) {
  if (checking.value || submitting.value) return
  checking.value = true
  try {
    const [snapshot, permissions] = await Promise.all([
      api<Status>('/public-certificate', 'GET', undefined, request.signal),
      api<RotationCapabilities>('/rotation-capabilities', 'GET', undefined, request.signal),
    ])
    state.value = snapshot
    capabilities.value = permissions
    error.value = ''
  } catch (reason) {
    if (showError && !request.signal.aborted) {
      error.value = reason instanceof Error ? reason.message : '读取公网业务证书失败'
    }
  } finally {
    checking.value = false
  }
}

function show() {
  if (!props.canManage) return
  expected.value = certificate.value?.generation ?? null
  submitError.value = ''
  receipt.value = ''
  open.value = true
}

function clearVerification() {
  password.value = ''
  code.value = ''
}

async function reload() {
  if (!props.canManage || !canConfirm.value || submitting.value || blocked.value) return
  submitting.value = true
  submitError.value = ''
  try {
    state.value = await credentialApi<Status>('/public-certificate', 'POST', {
      expected_generation: expected.value,
      password: password.value,
      verification_code: code.value,
    }, request.signal)
    receipt.value = certificate.value?.generation === expected.value
      ? '已重新检查证书，当前版本有效。'
      : '证书已通过验证，可在下方查看各入口使用的版本。'
    open.value = false
  } catch (reason) {
    if (!request.signal.aborted) submitError.value = reason instanceof Error ? reason.message : '重新加载公网业务证书失败'
  } finally {
    clearVerification()
    submitting.value = false
  }
}

onMounted(() => {
  void refresh()
  timer = window.setInterval(() => { if (!open.value) void refresh(false) }, 5000)
})
onUnmounted(() => {
  request.abort()
  clearVerification()
  if (timer !== undefined) window.clearInterval(timer)
})
</script>

<template>
  <section aria-label="公网业务证书" class="table-panel certificate-panel">
    <a-space wrap>
      <a-button :loading="checking" @click="refresh()">刷新状态</a-button>
      <a-button v-if="canManage" type="primary" :disabled="checking || !certificate || !!blocked" @click="show">重新加载证书</a-button>
    </a-space>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-alert v-else-if="state && !certificate" message="此网关尚未配置公网 HTTPS 或 HTTP/3 业务证书。" type="info" />
    <template v-if="certificate && state">
      <a-alert v-if="sourceError" :message="sourceError" type="warning" show-icon />
      <a-alert v-if="receipt" :message="receipt" type="success" show-icon />
      <p v-if="blocked" class="hint">{{ blocked }}</p>
      <a-descriptions bordered size="small" :column="1">
        <a-descriptions-item label="已验证的证书版本"><code>{{ certificate.generation ?? '尚未加载' }}</code></a-descriptions-item>
        <a-descriptions-item label="HTTPS 使用的版本"><code>{{ entry(state.https_configured, certificate.https_generation) }}</code></a-descriptions-item>
        <a-descriptions-item label="HTTP/3 使用的版本"><code>{{ entry(state.http3_configured, certificate.http3_generation) }}</code></a-descriptions-item>
        <a-descriptions-item label="到期时间">{{ formatted(certificate.expires_at) }}</a-descriptions-item>
        <a-descriptions-item label="加载时间">{{ formatted(certificate.loaded_at) }}</a-descriptions-item>
      </a-descriptions>
    </template>

    <a-modal v-if="canManage" v-model:open="open" title="重新加载公网业务证书" ok-text="验证并加载" cancel-text="取消"
      centered :confirm-loading="submitting" :closable="!submitting" :keyboard="!submitting" :mask-closable="false"
      :ok-button-props="{ disabled: !canConfirm }" :cancel-button-props="{ disabled: submitting }"
      @ok="reload" @cancel="clearVerification">
      <p>网关会重新读取配置中的证书和私钥。验证通过后，新连接会使用这份证书。</p>
      <a-alert v-if="submitError" :message="submitError" type="error" show-icon />
      <a-form v-if="open" layout="vertical" @submit="reload">
        <RotationVerificationFields v-model:password="password" v-model:code="code" :disabled="submitting" />
        <button type="submit" hidden />
      </a-form>
    </a-modal>
  </section>
</template>

<style scoped>
.certificate-panel { display: grid; gap: 12px; }
.certificate-panel code { overflow-wrap: anywhere; }
.hint { color: var(--console-muted); margin: 0; }
</style>
