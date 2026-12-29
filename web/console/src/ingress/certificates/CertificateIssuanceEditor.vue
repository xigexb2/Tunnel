<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { message, Switch as ASwitch } from 'ant-design-vue'
import { ApiError } from '../../api'
import { formatDateTime } from '../../display/date-time'
import {
  getCertificateIssuance, issuanceCredentialsPath, runCertificateIssuance, saveCertificateIssuance,
  type CertificateIssuanceConfig, type CertificateIssuanceProvider,
} from './certificate-api'
import type { DnsCredentialRef } from '../domains/certificate-renewal-api'
import type { PublicCertificate } from './certificate-api'
import CertificateDomains from './CertificateDomains.vue'
import CertificateQuery from './CertificateQuery.vue'
import DnsCredentialSelect from './DnsCredentialSelect.vue'
import { useIssuanceMonitor } from './useIssuanceMonitor'

const props = defineProps<{ certificate: PublicCertificate; busy?: boolean }>()
const emit = defineEmits<{ close: []; refresh: []; dirty: [value: boolean]; saving: [value: boolean] }>()
const loading = ref(true)
const saving = ref(false)
const submitting = ref(false)
const confirming = ref(false)
const saved = ref<CertificateIssuanceConfig>()
const statusPanel = ref<HTMLElement>()
const staleDraft = ref(false)
const statuses: Record<CertificateIssuanceConfig['status'], string> = {
  idle: '等待首次执行', changed: '配置已修改，需重新执行', scheduled: '已排队', running: '正在签发',
  failed: '签发失败', succeeded: '签发成功', exhausted: '已用完自动重试次数',
}
const failureMessages: Record<string, string> = {
  credential: '请检查 DNS 凭据和权限。',
  provider: '请检查域名解析、验证方式和服务商权限。',
  timeout: '签发超时，请检查域名解析和验证路径。',
  certificate: '签发结果未通过证书校验。',
  unavailable: '签发服务暂不可用，请稍后重试。',
}
const waiting = computed(() => !!saved.value?.enabled && ['scheduled', 'running'].includes(saved.value.status))
const statusColor = computed(() => {
  if (!saved.value?.enabled) return
  if (waiting.value) return 'processing'
  if (saved.value.status === 'succeeded') return 'green'
  if (saved.value.status === 'failed' || saved.value.status === 'exhausted') return 'red'
})
const error = ref('')
const feedback = ref<HTMLElement>()
const domainEditor = ref<InstanceType<typeof CertificateDomains>>()
const pendingDomains = ref('')
const initial = ref('')
const draft = reactive<{
  domains: string[]
  provider: CertificateIssuanceProvider
  enabled: boolean
  email: string
  renewBeforeDays: number | null
}>({ domains: [], provider: 'dns01', enabled: true, email: '', renewBeforeDays: 10 })
const credential = ref<DnsCredentialRef>()
const picker = ref<InstanceType<typeof DnsCredentialSelect>>()
const legacy = computed(() => saved.value?.provider === 'dns01' && !saved.value.credential_id)
const modeOptions = [
  { value: 'dns01', label: 'DNS-01' },
  { value: 'http01', label: 'HTTP-01' },
]
const loaded = ref(false)
const writing = computed(() => saving.value || submitting.value)
const disabled = computed(() => !loaded.value || loading.value || writing.value || !!props.busy)
const settingsKey = computed(() => JSON.stringify([
  draft.domains, draft.provider, draft.enabled, draft.email.trim(), draft.renewBeforeDays,
  draft.provider === 'dns01' ? [credential.value?.credential_id, credential.value?.provider] : null,
]))
const dirty = computed(() => loaded.value && (settingsKey.value !== initial.value || !!pendingDomains.value.trim()))
const paused = computed(() => disabled.value || confirming.value)
const { statusError, reconciling, recheck, read } = useIssuanceMonitor(props.certificate.id, saved, paused, receive)
const cooling = computed(() => !!saved.value?.manual_retry_at)
watch(dirty, value => emit('dirty', value), { immediate: true })
watch(dirty, value => {
  if (!value && staleDraft.value) recheck()
})
const canRun = computed(() => !disabled.value && !dirty.value && !waiting.value && !cooling.value
  && !reconciling.value && !staleDraft.value
  && !!saved.value?.enabled && !!saved.value.domains.length
  && (saved.value.provider === 'http01' || (legacy.value && saved.value.credentials_configured) || picker.value?.validationError === ''))
watch(writing, value => emit('saving', value), { flush: 'sync' })
const scope = new AbortController()

watch([() => draft.provider, credential], () => {
  error.value = ''
}, { flush: 'sync' })

function apply(config: CertificateIssuanceConfig | null) {
  statusError.value = ''
  staleDraft.value = false
  saved.value = config ?? undefined
  if (!config) {
    Object.assign(draft, { domains: [], provider: 'dns01', enabled: true, email: '', renewBeforeDays: 10 })
    credential.value = undefined
    initial.value = settingsKey.value
    return
  }
  draft.domains = config.domains.slice()
  draft.provider = config.provider
  draft.enabled = config.enabled
  draft.email = config.email
  draft.renewBeforeDays = config.renew_before_days ?? 10
  credential.value = config.provider === 'dns01' && config.dns_provider && config.credential_id
    ? { provider: config.dns_provider, credential_id: config.credential_id } : undefined
  initial.value = settingsKey.value
}

function receive(config: CertificateIssuanceConfig | null) {
  const previous = saved.value
  const changed = previous?.revision !== config?.revision
  if (changed && dirty.value) {
    // 保留正在填写的草稿及原修订号，防止覆盖另一窗口已提交的修改。
    staleDraft.value = true
  } else if (changed) {
    const problem = error.value
    apply(config)
    error.value = problem
  } else {
    saved.value = config ?? undefined
  }
  if (changed || reconciling.value || previous?.status !== config?.status
    || previous?.last_attempt_at !== config?.last_attempt_at || previous?.renewal_at !== config?.renewal_at) emit('refresh')
}

function uncertain(reason: unknown) {
  return !(reason instanceof ApiError) || [408, 409].includes(reason.status) || reason.status >= 500
}

function report(problem: string, field?: string) {
  error.value = problem
  void nextTick(() => {
    const target = field ? document.getElementById('certificate-issuance-' + field) : feedback.value
    target?.focus({ preventScroll: true })
    target?.scrollIntoView({ block: 'center' })
  })
}

async function load() {
  if (writing.value) return
  if (dirty.value) return read()
  loading.value = true
  error.value = ''
  try {
    const result = await getCertificateIssuance(props.certificate.id, scope.signal)
    if (scope.signal.aborted) return
    apply(result.config)
    loaded.value = true
    emit('refresh')
  } catch (reason) {
    if (!scope.signal.aborted) report(reason instanceof Error ? reason.message : '读取签发配置失败')
  } finally {
    if (!scope.signal.aborted) loading.value = false
  }
}

async function run() {
  const config = saved.value
  if (!confirming.value || !config || !canRun.value) return
  submitting.value = true
  error.value = ''
  try {
    const result = await runCertificateIssuance(props.certificate.id, config.revision, scope.signal)
    if (!result.config || ['idle', 'changed'].includes(result.config.status)) {
      throw new Error('服务端未确认签发任务，正在重新核对状态。')
    }
    apply(result.config)
    message.info('签发状态：' + statuses[result.config.status])
    emit('refresh')
    void nextTick(() => statusPanel.value?.scrollIntoView({ block: 'nearest' }))
  } catch (reason) {
    if (scope.signal.aborted) return
    report(reason instanceof Error ? reason.message : '提交签发任务失败，请刷新确认')
    if (uncertain(reason)) recheck()
  } finally {
    confirming.value = false
    submitting.value = false
  }
}

function normalize(value: string | undefined) {
  return (value ?? '').replace(/[\u200B\u200C\u200D\u2060\uFEFF]/gu, '').trim()
}

function validateEmail(email: string) {
  return /^[!-~]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email) && email.split('@').length === 2
}

async function save() {
  if (disabled.value || confirming.value || waiting.value || reconciling.value || staleDraft.value || (saved.value && !dirty.value)) return
  error.value = ''
  const domains = domainEditor.value?.validate()
  if (!domains) return
  const days = draft.renewBeforeDays
  if (days == null || !Number.isInteger(days) || days < 2 || days > 60) {
    report('提前续签天数须为 2 至 60 的整数', 'days')
    return
  }
  const email = normalize(draft.email)
  if (!email || !validateEmail(email)) {
    report('请输入有效的 ACME 联系邮箱', 'email')
    return
  }
  const selected = draft.provider === 'dns01' ? credential.value : undefined
  if (draft.provider === 'dns01' && (!selected || picker.value?.validationError !== '')) {
    report(picker.value?.validationError || '请选择 DNS 凭据。', 'credential')
    return
  }
  saving.value = true
  try {
    const missing = await domainEditor.value?.checkForSave(domains)
    if (scope.signal.aborted) return
    const result = await saveCertificateIssuance(props.certificate.id, {
      domains,
      provider: draft.provider,
      enabled: draft.enabled,
      email,
      renew_before_days: days,
      dns_provider: selected?.provider,
      credential_id: selected?.credential_id,
      revision: saved.value?.revision ?? 0,
    }, scope.signal)
    if (!result.config || JSON.stringify(result.config.domains) !== JSON.stringify(domains)) {
      throw new Error('服务端返回的签发域名与提交内容不一致，请重新打开核对')
    }
    if (result.config.renew_before_days !== days) throw new Error('服务端返回的续签天数与提交内容不一致，请重新打开核对')
    if (result.config.provider !== draft.provider || (result.config.credential_id ?? undefined) !== selected?.credential_id
      || (result.config.dns_provider ?? undefined) !== selected?.provider) {
      throw new Error('服务端返回的验证方式或 DNS 凭据与提交内容不一致，请重新打开核对')
    }
    apply(result.config)
    if (missing && result.config.enabled) {
      message.warning(`已保存。当前证书未包含 ${missing} 个域名，请重新签发。`)
    } else message.success(!result.config.enabled ? '签发配置已保存并停用'
      : result.config.status === 'failed' ? '配置已保存，保留原自动重试计划'
      : result.config.renewal_at ? '配置已保存，续签时间已更新' : '配置已保存，请手动执行一次签发以开启自动续签')
    emit('refresh')
  } catch (reason) {
    if (scope.signal.aborted) return
    report(reason instanceof ApiError && reason.status === 409
      ? reason.message || '签发配置已被其他操作更新，请刷新后重试'
      : reason instanceof Error ? reason.message : '保存签发配置失败')
    if (uncertain(reason)) recheck()
  } finally {
    saving.value = false
  }
}

onBeforeUnmount(() => {
  scope.abort()
  emit('dirty', false)
  emit('saving', false)
})
void load()
</script>

<template>
  <CertificateQuery v-if="certificate.fingerprint" :certificate-id="certificate.id" :fingerprint="certificate.fingerprint"
    :expires-at="certificate.expires_at" @refresh="emit('refresh')" />
  <a-spin :spinning="loading">
    <a-form layout="vertical" class="issuance-editor" @submit.prevent="save">
      <div v-if="error" ref="feedback" tabindex="-1" role="alert"><a-alert type="error" show-icon :message="error" /></div>
      <a-alert v-if="staleDraft" type="warning" show-icon message="服务端配置已有更新，已保留本地草稿。请核对后重新打开签发配置。" />
      <a-alert v-if="statusError" type="warning" show-icon :message="statusError" />
      <p v-else-if="reconciling" role="status">正在核对服务端签发状态…</p>
      <a-button v-if="!loaded && !loading" @click="load">重新加载签发配置</a-button>
      <section v-if="saved" ref="statusPanel" class="status" aria-label="签发状态" aria-live="polite">
        <div class="status-line">
          <strong>签发状态</strong>
          <a-tag :color="statusColor">
            {{ saved.enabled ? statuses[saved.status] : '已停用' }}
          </a-tag>
          <a-button html-type="button" size="small" :disabled="disabled" @click="load">刷新状态</a-button>
        </div>
        <span v-if="saved.enabled && saved.renewal_at">续签时间 {{ formatDateTime(saved.renewal_at) }}</span>
        <span v-else-if="saved.enabled && saved.status === 'failed' && saved.next_attempt_at">下次自动重试 {{ formatDateTime(saved.next_attempt_at) }}</span>
        <span v-if="saved.last_attempt_at">最近尝试 {{ formatDateTime(saved.last_attempt_at) }}</span>
        <span v-if="saved.enabled && cooling">允许再次手动执行 {{ formatDateTime(saved.manual_retry_at) }}（保护期 5 分钟）</span>
        <a-alert v-if="saved.last_error" type="warning" show-icon
          :message="failureMessages[saved.last_error] ?? '签发失败，请检查域名和验证配置。'" />
      </section>
      <CertificateDomains ref="domainEditor" v-model="draft.domains" v-model:pending="pendingDomains"
        :certificate-id="certificate.id" :fingerprint="certificate.fingerprint" :provider="draft.provider"
        :disabled="disabled || waiting" @refresh="emit('refresh')" />
      <div class="issuance-fields">
        <a-form-item label="启用签发" extra="首次配置或修改域名、验证方式、凭据、邮箱后，请手动执行签发。仅调整天数会更新已有续签计划。">
          <ASwitch v-model:checked="draft.enabled" aria-label="启用签发" :disabled="disabled || waiting" checked-children="启用" un-checked-children="停用" />
        </a-form-item>
        <a-form-item label="提前续签天数" html-for="certificate-issuance-days" required extra="到期前 2 至 60 天，默认 10 天。">
          <a-input-number id="certificate-issuance-days" v-model:value="draft.renewBeforeDays"
            :min="2" :max="60" :precision="0" inputmode="numeric" :disabled="disabled || waiting" />
        </a-form-item>
      </div>
      <div class="issuance-fields">
        <a-form-item label="验证方式" html-for="certificate-issuance-provider" required>
          <a-select id="certificate-issuance-provider" v-model:value="draft.provider" :options="modeOptions" :disabled="disabled || waiting" />
        </a-form-item>
        <a-form-item label="ACME 联系邮箱" html-for="certificate-issuance-email" required>
          <a-input id="certificate-issuance-email" v-model:value="draft.email" inputmode="email" autocomplete="email"
            :maxlength="254" :disabled="disabled || waiting" placeholder="例如 ops@example.net" />
        </a-form-item>
      </div>
      <DnsCredentialSelect v-if="loaded && draft.provider === 'dns01'" ref="picker" v-model="credential"
        field-id="certificate-issuance-credential" :path="issuanceCredentialsPath(certificate.id)" :legacy="legacy"
        :disabled="disabled || waiting" />
      <a-alert v-if="draft.provider === 'http01'" type="info" show-icon message="HTTP-01 需要公网 80 端口能够访问 ACME 质询路径。"
        :description="saved?.provider === 'dns01' ? '保存后此证书将不再使用 DNS 凭据。' : undefined" />
      <div class="actions">
        <a-button html-type="button" :disabled="writing" @click="emit('close')">取消</a-button>
        <a-button type="primary" html-type="submit" :loading="saving" :disabled="disabled || waiting || reconciling || staleDraft || (!!saved && !dirty)">保存</a-button>
        <a-button html-type="button" :disabled="!canRun" @click="confirming = true">执行签发</a-button>
      </div>
    </a-form>
  </a-spin>
  <a-modal v-if="saved" v-model:open="confirming" title="确认执行签发？" centered
    ok-text="确认签发" cancel-text="取消" :confirm-loading="submitting" :closable="!submitting" :keyboard="!submitting"
    :cancel-button-props="{ disabled: submitting }" @ok="run">
    <p class="summary">主域名为 <strong>{{ saved.domains[0] }}</strong>，共 {{ saved.domains.length }} 个域名。</p>
    <p v-if="certificate.source === 'manual'">签发成功后将替换当前手动证书，已关联的域名将使用新证书。</p>
    <p>确认后将使用已保存的 {{ saved.provider === 'http01' ? 'HTTP-01' : 'DNS-01' }} 配置提交签发任务，并开启后续自动续签。</p>
  </a-modal>
</template>

<style scoped>
.issuance-editor { display: grid; grid-template-columns: minmax(0, 1fr); gap: 16px; overflow-wrap: anywhere; }
.issuance-editor > *, .issuance-fields > * { min-inline-size: 0; }
.status { display: grid; gap: 8px; }
.status-line { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.status-line button { margin-inline-start: auto; }
.summary { overflow-wrap: anywhere; }
.issuance-editor :deep(.ant-form-item) { margin: 0; }
.issuance-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 10px; padding-block-start: 16px; border-block-start: 1px solid var(--console-border); }
@media (max-width: 520px) { .issuance-fields { grid-template-columns: minmax(0, 1fr); } }
</style>
