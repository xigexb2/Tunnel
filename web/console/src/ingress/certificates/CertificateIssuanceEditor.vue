<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref } from 'vue'
import { message, Switch as ASwitch } from 'ant-design-vue'
import { ApiError } from '../../api'
import {
  getCertificateIssuance, saveCertificateIssuance, type CertificateIssuanceConfig, type CertificateIssuanceProvider,
} from './certificate-api'
import { dnsProviders, type DnsProvider } from '../domains/certificate-renewal-api'
import type { PublicCertificate } from './certificate-api'

const props = defineProps<{ certificate: PublicCertificate; busy?: boolean }>()
const emit = defineEmits<{ close: []; saved: [] }>()
const loading = ref(true)
const saving = ref(false)
const error = ref('')
const revision = ref<number | undefined>()
const draft = reactive<{
  provider: CertificateIssuanceProvider
  enabled: boolean
  email: string
  dns_provider: DnsProvider
  credentials: Record<string, string>
}>({ provider: 'dns01', enabled: true, email: '', dns_provider: 'cloudflare', credentials: {} })
const dnsOptions = Object.entries(dnsProviders).map(([value, item]) => ({ value, label: item.label }))
const modeOptions = [
  { value: 'dns01', label: 'DNS-01' },
  { value: 'http01', label: 'HTTP-01' },
]
const fields = computed(() => dnsProviders[draft.dns_provider].fields)
const credentialsConfigured = ref(false)
const scope = new AbortController()

function apply(config: CertificateIssuanceConfig | null) {
  if (!config) return
  draft.provider = config.provider
  draft.enabled = config.enabled
  draft.email = config.email
  if (config.dns_provider && config.dns_provider in dnsProviders) draft.dns_provider = config.dns_provider
  credentialsConfigured.value = Boolean(config.credentials_configured)
  revision.value = config.revision
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const result = await getCertificateIssuance(props.certificate.id, scope.signal)
    apply(result.config)
  } catch (reason) {
    if (!scope.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取签发配置失败'
  } finally {
    if (!scope.signal.aborted) loading.value = false
  }
}

function normalize(value: string | undefined) {
  return (value ?? '').replace(/[\u200B\u200C\u200D\u2060\uFEFF]/gu, '').trim()
}

function validateEmail(email: string) {
  return /^[!-~]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email) && email.split('@').length === 2
}

async function save() {
  error.value = ''
  const email = normalize(draft.email)
  if (!email || !validateEmail(email)) {
    error.value = '请输入有效的 ACME 联系邮箱'
    return
  }
  const credentials = Object.fromEntries(fields.value
    .map(field => [field.name, normalize(draft.credentials[field.name])])
    .filter(([, value]) => Boolean(value)))
  if (draft.provider === 'dns01' && !Object.keys(credentials).length && !credentialsConfigured.value) {
    error.value = '首次配置 DNS-01 时请填写 DNS 服务商凭据'
    return
  }
  saving.value = true
  try {
    const result = await saveCertificateIssuance(props.certificate.id, {
      provider: draft.provider,
      enabled: draft.enabled,
      email,
      dns_provider: draft.provider === 'dns01' ? draft.dns_provider : undefined,
      credentials: draft.provider === 'dns01' && Object.keys(credentials).length ? credentials : undefined,
      revision: revision.value ?? 0,
    }, scope.signal)
    apply(result.config)
    draft.credentials = {}
    message.success('证书签发配置已保存，未执行签发')
    emit('saved')
  } catch (reason) {
    error.value = reason instanceof ApiError && reason.status === 409
      ? reason.message || '签发配置已被其他操作更新，请刷新后重试'
      : reason instanceof Error ? reason.message : '保存签发配置失败'
  } finally {
    saving.value = false
  }
}

onBeforeUnmount(() => scope.abort())
void load()
</script>

<template>
  <a-spin :spinning="loading">
    <a-form layout="vertical" class="issuance-editor" @submit.prevent="save">
      <a-alert v-if="error" type="error" show-icon :message="error" />
      <a-form-item label="启用自动签发" extra="保存只更新配置，不会立即执行签发。已有域名的签发执行仍在域名页面单独发起。">
        <ASwitch v-model:checked="draft.enabled" :disabled="saving || loading" checked-children="启用" un-checked-children="停用" />
      </a-form-item>
      <div class="issuance-fields">
        <a-form-item label="验证方式" html-for="certificate-issuance-provider" required>
          <a-select id="certificate-issuance-provider" v-model:value="draft.provider" :options="modeOptions" :disabled="saving || loading" />
        </a-form-item>
        <a-form-item label="ACME 联系邮箱" html-for="certificate-issuance-email" required>
          <a-input id="certificate-issuance-email" v-model:value="draft.email" inputmode="email" autocomplete="email"
            :maxlength="254" :disabled="saving || loading" placeholder="例如 ops@example.net" />
        </a-form-item>
      </div>
      <template v-if="draft.provider === 'dns01'">
        <a-form-item label="DNS 服务商" html-for="certificate-issuance-dns-provider" required>
          <a-select id="certificate-issuance-dns-provider" v-model:value="draft.dns_provider" :options="dnsOptions"
            show-search option-filter-prop="label" :disabled="saving || loading" />
        </a-form-item>
        <fieldset class="credentials">
          <legend>DNS 凭据</legend>
          <p>首次配置请填写凭据，后续留空会保留已保存的凭据。凭据只用于签发，不会触发签发任务。</p>
          <a-form-item v-for="field in fields" :key="field.name" :label="field.label" :html-for="'certificate-issuance-' + field.name">
            <a-input-password :id="'certificate-issuance-' + field.name" v-model:value="draft.credentials[field.name]"
              :maxlength="256" autocomplete="new-password" :visibility-toggle="false" :disabled="saving || loading" />
          </a-form-item>
        </fieldset>
      </template>
      <a-alert v-else type="info" show-icon message="HTTP-01 需要公网 80 端口能够访问 ACME 质询路径。" />
      <div class="actions">
        <a-button :disabled="saving" @click="emit('close')">取消</a-button>
        <a-button type="primary" html-type="submit" :loading="saving">保存签发配置</a-button>
      </div>
    </a-form>
  </a-spin>
</template>

<style scoped>
.issuance-editor { display: grid; gap: 16px; }
.issuance-editor :deep(.ant-form-item) { margin: 0; }
.issuance-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.credentials { min-inline-size: 0; margin: 0; padding: 4px 14px 14px; border: 1px solid var(--console-border); border-radius: 10px; background: var(--console-surface-muted); }
.credentials legend { inline-size: auto; padding-inline: 5px; color: var(--console-text); font-weight: 600; }
.credentials p { margin: 0 0 12px; color: var(--console-muted); }
.actions { display: flex; justify-content: flex-end; gap: 10px; padding-block-start: 16px; border-block-start: 1px solid var(--console-border); }
@media (max-width: 520px) { .issuance-fields { grid-template-columns: minmax(0, 1fr); } }
</style>
