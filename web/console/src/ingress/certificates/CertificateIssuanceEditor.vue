<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { message, Switch as ASwitch } from 'ant-design-vue'
import { ApiError } from '../../api'
import { formatDateTime } from '../../display/date-time'
import {
  getCertificateIssuance, runCertificateIssuance, saveCertificateIssuance,
  type CertificateIssuanceConfig, type CertificateIssuanceProvider,
} from './certificate-api'
import { dnsProviders, type DnsProvider } from '../domains/certificate-renewal-api'
import type { PublicCertificate } from './certificate-api'
import CertificateDomains from './CertificateDomains.vue'

const props = defineProps<{ certificate: PublicCertificate; busy?: boolean }>()
const emit = defineEmits<{ close: []; saved: []; dirty: [value: boolean]; saving: [value: boolean] }>()
const loading = ref(true)
const saving = ref(false)
const submitting = ref(false)
const confirming = ref(false)
const saved = ref<CertificateIssuanceConfig>()
const statusPanel = ref<HTMLElement>()
const statusError = ref('')
const statuses: Record<CertificateIssuanceConfig['status'], string> = {
  idle: '等待手动执行', scheduled: '已排期', running: '正在签发',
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
  dns_provider: DnsProvider
  credentials: Record<string, string>
}>({ domains: [], provider: 'dns01', enabled: true, email: '', dns_provider: 'cloudflare', credentials: {} })
const dnsOptions = Object.entries(dnsProviders).map(([value, item]) => ({ value, label: item.label }))
const modeOptions = [
  { value: 'dns01', label: 'DNS-01' },
  { value: 'http01', label: 'HTTP-01' },
]
const fields = computed(() => dnsProviders[draft.dns_provider].fields)
const savedProvider = ref<DnsProvider>()
const canReuse = computed(() => draft.dns_provider === savedProvider.value)
const loaded = ref(false)
const writing = computed(() => saving.value || submitting.value)
const disabled = computed(() => !loaded.value || loading.value || writing.value || !!props.busy)
const settingsKey = computed(() => JSON.stringify([
  draft.domains, draft.provider, draft.enabled, draft.email.trim(), draft.provider === 'dns01' ? draft.dns_provider : '',
]))
const dirty = computed(() => loaded.value && (settingsKey.value !== initial.value || !!pendingDomains.value.trim()
  || Object.values(draft.credentials).some(value => !!value)))
watch(dirty, value => emit('dirty', value), { immediate: true })
const canRun = computed(() => !disabled.value && !dirty.value && !waiting.value
  && !!saved.value?.enabled && !!saved.value.domains.length)
watch(writing, value => emit('saving', value), { flush: 'sync' })
const scope = new AbortController()

watch([() => draft.provider, () => draft.dns_provider], () => {
  // 不跨服务商保留同名字段，避免把密钥误交给另一家服务商。
  draft.credentials = {}
  error.value = ''
}, { flush: 'sync' })

function apply(config: CertificateIssuanceConfig | null) {
  statusError.value = ''
  saved.value = config ?? undefined
  if (!config) {
    Object.assign(draft, { domains: [], provider: 'dns01', enabled: true, email: '', dns_provider: 'cloudflare', credentials: {} })
    savedProvider.value = undefined
    initial.value = settingsKey.value
    return
  }
  draft.domains = config.domains.slice()
  draft.provider = config.provider
  draft.enabled = config.enabled
  draft.email = config.email
  if (config.dns_provider && config.dns_provider in dnsProviders) draft.dns_provider = config.dns_provider
  savedProvider.value = config.provider === 'dns01' && config.credentials_configured ? config.dns_provider ?? undefined : undefined
  initial.value = settingsKey.value
  draft.credentials = {}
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
  if (writing.value || dirty.value) return
  loading.value = true
  error.value = ''
  try {
    const result = await getCertificateIssuance(props.certificate.id, scope.signal)
    apply(result.config)
    loaded.value = true
  } catch (reason) {
    if (!scope.signal.aborted) report(reason instanceof Error ? reason.message : '读取签发配置失败')
  } finally {
    if (!scope.signal.aborted) loading.value = false
  }
}

// 只刷新已提交的任务，切换配置、编辑草稿或关闭抽屉时立即取消查询。
watch([saved, disabled, dirty, confirming], ([config, blocked, changed, dialog], _, cleanup) => {
  if (!config?.enabled || blocked || changed || dialog || !waiting.value) return
  const request = new AbortController()
  let reading = false
  const timer = window.setInterval(async () => {
    if (reading || document.hidden) return
    reading = true
    try {
      const result = await getCertificateIssuance(props.certificate.id, request.signal)
      if (request.signal.aborted || dirty.value || disabled.value || saved.value !== config) return
      apply(result.config)
      if (!waiting.value) emit('saved')
    } catch {
      if (!request.signal.aborted) statusError.value = '暂时无法刷新签发状态，将自动重试。'
    } finally {
      reading = false
    }
  }, 5000)
  cleanup(() => {
    request.abort()
    window.clearInterval(timer)
  })
})

async function run() {
  const config = saved.value
  if (!confirming.value || !config || !canRun.value) return
  submitting.value = true
  error.value = ''
  try {
    const result = await runCertificateIssuance(props.certificate.id, config.revision, scope.signal)
    if (!result.config) throw new Error('未能读取签发任务状态，请刷新确认')
    apply(result.config)
    message.success('已提交签发任务，请查看签发状态')
    emit('saved')
    void nextTick(() => statusPanel.value?.scrollIntoView({ block: 'nearest' }))
  } catch (reason) {
    if (!scope.signal.aborted) report(reason instanceof Error ? reason.message : '提交签发任务失败，请刷新确认')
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
  if (disabled.value || confirming.value || waiting.value || (saved.value && !dirty.value)) return
  error.value = ''
  const domains = domainEditor.value?.validate()
  if (!domains) return
  const email = normalize(draft.email)
  if (!email || !validateEmail(email)) {
    report('请输入有效的 ACME 联系邮箱', 'email')
    return
  }
  const credentials = Object.fromEntries(fields.value
    .map(field => [field.name, normalize(draft.credentials[field.name])])
    .filter(([, value]) => Boolean(value)))
  if (draft.provider === 'dns01' && (!canReuse.value || Object.keys(credentials).length)) {
    for (const { name, label } of fields.value) {
      const value = credentials[name]
      if (!value || !/^[!-~]{1,256}$/.test(value)) {
        report(value ? `请检查 ${label}，使用 1 至 256 个不含空格的可见字符` : `请填写 ${label}`, name)
        return
      }
      if (name === 'region' && !/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(value)) {
        report('请填写华为云区域，例如 cn-north-4', name)
        return
      }
    }
  }
  saving.value = true
  try {
    const result = await saveCertificateIssuance(props.certificate.id, {
      domains,
      provider: draft.provider,
      enabled: draft.enabled,
      email,
      dns_provider: draft.provider === 'dns01' ? draft.dns_provider : undefined,
      credentials: draft.provider === 'dns01' && Object.keys(credentials).length ? credentials : undefined,
      revision: saved.value?.revision ?? 0,
    }, scope.signal)
    if (!result.config || JSON.stringify(result.config.domains) !== JSON.stringify(domains)) {
      throw new Error('服务端返回的签发域名与提交内容不一致，请重新打开核对')
    }
    apply(result.config)
    message.success(draft.enabled ? '配置已保存，请手动执行一次签发以开启自动续签' : '签发配置已保存并停用')
    emit('saved')
  } catch (reason) {
    if (scope.signal.aborted) return
    report(reason instanceof ApiError && reason.status === 409
      ? reason.message || '签发配置已被其他操作更新，请刷新后重试'
      : reason instanceof Error ? reason.message : '保存签发配置失败')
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
  <a-spin :spinning="loading">
    <a-form layout="vertical" class="issuance-editor" @submit.prevent="save">
      <div v-if="error" ref="feedback" tabindex="-1" role="alert"><a-alert type="error" show-icon :message="error" /></div>
      <a-button v-if="!loaded && !loading" @click="load">重新加载签发配置</a-button>
      <section v-if="saved" ref="statusPanel" class="status" aria-label="签发状态" aria-live="polite">
        <div class="status-line">
          <strong>签发状态</strong>
          <a-tag :color="statusColor">
            {{ saved.enabled ? statuses[saved.status] : '已停用' }}
          </a-tag>
          <a-button html-type="button" size="small" :disabled="disabled || dirty" @click="load">刷新状态</a-button>
        </div>
        <span v-if="saved.enabled && saved.next_attempt_at">下次尝试 {{ formatDateTime(saved.next_attempt_at) }}</span>
        <a-alert v-if="saved.last_error" type="warning" show-icon
          :message="failureMessages[saved.last_error] ?? '签发失败，请检查域名和验证配置。'" />
        <p v-if="statusError">{{ statusError }}</p>
      </section>
      <CertificateDomains ref="domainEditor" v-model="draft.domains" v-model:pending="pendingDomains"
        :provider="draft.provider" :disabled="disabled || waiting" />
      <a-form-item label="启用签发" extra="首次配置或修改后，需先保存，再手动执行一次签发，后续才会自动续签。">
        <ASwitch v-model:checked="draft.enabled" aria-label="启用签发" :disabled="disabled || waiting" checked-children="启用" un-checked-children="停用" />
      </a-form-item>
      <div class="issuance-fields">
        <a-form-item label="验证方式" html-for="certificate-issuance-provider" required>
          <a-select id="certificate-issuance-provider" v-model:value="draft.provider" :options="modeOptions" :disabled="disabled || waiting" />
        </a-form-item>
        <a-form-item label="ACME 联系邮箱" html-for="certificate-issuance-email" required>
          <a-input id="certificate-issuance-email" v-model:value="draft.email" inputmode="email" autocomplete="email"
            :maxlength="254" :disabled="disabled || waiting" placeholder="例如 ops@example.net" />
        </a-form-item>
      </div>
      <template v-if="draft.provider === 'dns01'">
        <a-form-item label="DNS 服务商" html-for="certificate-issuance-dns-provider" required>
          <a-select id="certificate-issuance-dns-provider" v-model:value="draft.dns_provider" :options="dnsOptions"
            show-search option-filter-prop="label" :disabled="disabled || waiting" />
        </a-form-item>
        <fieldset class="credentials">
          <legend>DNS 凭据</legend>
          <p>{{ canReuse ? '全部留空将保留原凭据。如需替换，请填写全部字段。' : '首次配置或更换服务商时，请填写全部凭据。' }}</p>
          <a-form-item v-for="field in fields" :key="field.name" :label="field.label" :html-for="'certificate-issuance-' + field.name">
            <a-input-password :id="'certificate-issuance-' + field.name" v-model:value="draft.credentials[field.name]"
              :maxlength="256" autocomplete="new-password" :visibility-toggle="false" :disabled="disabled || waiting" />
          </a-form-item>
        </fieldset>
      </template>
      <a-alert v-else type="info" show-icon message="HTTP-01 需要公网 80 端口能够访问 ACME 质询路径。"
        :description="savedProvider ? '保存后会清除原 DNS 凭据。' : undefined" />
      <div class="actions">
        <a-button html-type="button" :disabled="writing" @click="emit('close')">取消</a-button>
        <a-button type="primary" html-type="submit" :loading="saving" :disabled="disabled || waiting || (!!saved && !dirty)">保存签发配置</a-button>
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
.credentials { min-inline-size: 0; margin: 0; padding: 4px 14px 14px; border: 1px solid var(--console-border); border-radius: 10px; background: var(--console-surface-muted); }
.credentials legend { inline-size: auto; padding-inline: 5px; color: var(--console-text); font-weight: 600; }
.credentials p { margin: 0 0 12px; color: var(--console-muted); }
.actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 10px; padding-block-start: 16px; border-block-start: 1px solid var(--console-border); }
@media (max-width: 520px) { .issuance-fields { grid-template-columns: minmax(0, 1fr); } }
</style>
