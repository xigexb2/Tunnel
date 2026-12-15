<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Switch as ASwitch } from 'ant-design-vue'
import { defaultMaxRetries } from './acme-options'
import { dnsProviders, type DnsCredentials, type DnsProvider, type RenewalPolicy, type RenewalPolicyInput, type RenewalWrite } from './certificate-renewal-api'
import DomainSigningFields from './DomainSigningFields.vue'

const props = defineProps<{
  host: string; otherHosts: string[]; policy?: RenewalPolicy; available: boolean; busy: boolean; hasCertificate: boolean
}>()
const emit = defineEmits<{ save: [input: RenewalWrite]; dirty: [value: boolean]; cancel: [] }>()
const signing = ref<InstanceType<typeof DomainSigningFields>>()
const signingChanged = ref(false)
const initialRetries = props.policy?.options?.max_retries ?? defaultMaxRetries
const maxRetries = ref<number | null>(initialRetries)
const extra = ref(props.policy?.options?.additional_domains?.slice() ?? [])
const extraInitial = JSON.stringify(extra.value)
const selectable = computed(() => props.otherHosts.map(host => ({
  value: host, label: host, disabled: extra.value.length >= 99 && !extra.value.includes(host),
})))
const options = Object.entries(dnsProviders).map(([value, item]) => ({ value, label: item.label }))
const wildcard = computed(() => props.host.startsWith('*.') || extra.value.some(name => name.startsWith('*.')))
const modes = computed(() => [
  { value: 'dns', label: 'DNS-01' }, { value: 'http', label: 'HTTP-01', disabled: wildcard.value },
])
const draft = reactive<RenewalPolicyInput>({
  provider: props.policy?.provider ?? 'cloudflare',
  email: props.policy?.email ?? '',
  enabled: props.available && (props.policy?.enabled ?? true),
  revision: props.policy?.revision ?? 0,
  renew_before_days: props.policy?.renew_before_days ?? 10,
})
const previousDns = ref<DnsProvider>(draft.provider === 'http01' ? 'cloudflare' : draft.provider)
const mode = computed({
  get: () => draft.provider === 'http01' ? 'http' : 'dns',
  set: value => {
    if (draft.provider !== 'http01') previousDns.value = draft.provider
    draft.provider = value === 'http' && !wildcard.value ? 'http01' : previousDns.value
  },
})
const credentials = ref<DnsCredentials>({})
watch(wildcard, value => { if (value) mode.value = 'dns' }, { immediate: true })
const error = ref('')
const feedback = ref<HTMLElement>()
watch(error, value => { if (value) feedback.value?.focus() }, { flush: 'post' })
const fields = computed(() => draft.provider === 'http01' ? [] : dnsProviders[draft.provider].fields)
const replacingCredentials = computed(() => Object.values(credentials.value).some(Boolean))
const credentialRequired = computed(() => mode.value === 'dns' && (draft.provider !== props.policy?.provider || replacingCredentials.value))
const initial = { ...draft }
const dirty = computed(() => draft.provider !== initial.provider || draft.email.trim() !== initial.email
  || signingChanged.value || maxRetries.value !== initialRetries || JSON.stringify(extra.value) !== extraInitial
  || draft.renew_before_days !== initial.renew_before_days || (props.available && draft.enabled !== initial.enabled) || replacingCredentials.value)
watch(dirty, value => emit('dirty', value), { immediate: true })

watch(() => draft.provider, () => {
  credentials.value = {}
  error.value = ''
})

function save() {
  if (props.busy || !signing.value) return
  const email = draft.email.trim()
  const replacing = credentialRequired.value
  error.value = ''
  if (extra.value.length > 99 || extra.value.some(host => !props.otherHosts.includes(host))) {
    error.value = '请选择同一账号下已登记的域名，附加域名最多 99 个'
    return
  }
  if (draft.provider === 'http01' && wildcard.value) {
    error.value = '通配域名请使用 DNS-01 验证'
    return
  }
  if (!Number.isInteger(draft.renew_before_days) || draft.renew_before_days < 1 || draft.renew_before_days > 60) {
    error.value = '提前续签天数须为 1 至 60 的整数'
    return
  }
  if (maxRetries.value == null || !Number.isInteger(maxRetries.value) || maxRetries.value < 0 || maxRetries.value > 10) {
    error.value = '自动重试次数须为 0 至 10 的整数'
    return
  }
  if (!email) {
    error.value = '请输入 ACME 联系邮箱'
    return
  }
  if (!/^[!-~]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email) || email.split('@').length !== 2) {
    error.value = '请输入有效的 ACME 联系邮箱'
    return
  }
  if (replacing) {
    for (const field of fields.value) {
      const value = credentials.value[field.name]
      if (field.name === 'region' && !/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(value ?? '')) {
        error.value = '请填写华为云区域，例如 cn-north-4'
        return
      }
      if (!value || !/^[!-~]{1,256}$/.test(value)) {
        error.value = !value ? `请输入 ${field.label}` : `请检查 ${field.label}，使用 1 至 256 个不含空格的可见字符`
        return
      }
    }
  }
  const replacement = replacing ? Object.fromEntries(fields.value.map(({ name }) => [name, credentials.value[name]])) : undefined
  try {
    const input = signing.value.validate()
    input.options.max_retries = maxRetries.value
    input.options.additional_domains = extra.value.slice()
    emit('save', { ...draft, ...input, email, enabled: props.available && draft.enabled, credentials: replacement })
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '请检查签发设置'
  }
}
</script>

<template>
  <a-form layout="vertical" class="renewal-editor" @submit.prevent="save">
    <div v-if="error" ref="feedback" tabindex="-1"><a-alert type="error" show-icon :message="error" /></div>
    <h3>参数设置</h3>
    <div class="renewal-fields">
      <a-form-item label="主域名" html-for="acme-primary"><a-input id="acme-primary" :value="host" readonly /></a-form-item>
      <a-form-item label="ACME 联系邮箱" html-for="certificate-renewal-email" required>
        <a-input id="certificate-renewal-email" v-model:value="draft.email" inputmode="email" autocomplete="email"
          :maxlength="254" placeholder="例如 ops@example.net" :disabled="busy" />
      </a-form-item>
    </div>
    <a-form-item label="附加域名" html-for="acme-extra" :extra="'仅可选择同一账号的已登记域名，已选 ' + extra.length + ' / 99。'">
      <a-select id="acme-extra" v-model:value="extra" mode="multiple" show-search :options="selectable" :disabled="busy"
        placeholder="可选，与主域名共用证书" option-filter-prop="label" allow-clear :max-tag-count="4" />
    </a-form-item>
    <h3>执行策略</h3>
    <div class="renewal-toggle">
      <label for="certificate-renewal-enabled">启用自动续签</label>
      <ASwitch id="certificate-renewal-enabled" v-model:checked="draft.enabled" aria-label="启用自动续签" :disabled="busy || !available" />
    </div>
    <div class="renewal-fields">
      <a-form-item label="提前续签天数" html-for="certificate-renewal-days" required extra="到期前 1 至 60 天，默认 10 天。">
        <a-input-number id="certificate-renewal-days" v-model:value="draft.renew_before_days" :min="1" :max="60"
          :precision="0" :disabled="busy" />
      </a-form-item>
      <a-form-item label="签发失败后自动重试次数" html-for="certificate-renewal-retries" required
        extra="可填 0 至 10 次，默认 5 次。首次签发不计入，填 0 只尝试一次。">
        <a-input-number id="certificate-renewal-retries" v-model:value="maxRetries" inputmode="numeric"
          :step="1" :disabled="busy" />
      </a-form-item>
    </div>
    <p v-if="maxRetries" class="retry-hint">首次失败后等待 5 分钟，之后每次翻倍，最长 6 小时。每次再随机延迟 0 至 59 秒。</p>
    <h3>验证质询</h3>
    <div class="renewal-fields">
      <a-form-item label="验证方式" html-for="certificate-renewal-mode" required
        :extra="wildcard ? '通配域名仅支持 DNS-01。' : undefined">
        <a-select id="certificate-renewal-mode" v-model:value="mode" :options="modes" :disabled="busy" />
      </a-form-item>
      <a-form-item v-if="mode === 'dns'" label="DNS 服务商" html-for="certificate-renewal-provider" required>
        <a-select id="certificate-renewal-provider" v-model:value="draft.provider" :options="options" :disabled="busy"
          show-search option-filter-prop="label" />
      </a-form-item>
    </div>
    <a-alert v-if="mode === 'http'" type="info" show-icon message="HTTP-01 通过公网 80 端口验证域名。如使用反向代理，请保留 Host 和请求路径并转发至 Tunnel HTTP 入口。"
      :description="policy && policy.provider !== 'http01' ? '保存后会清除原 DNS 凭据。' : undefined" />
    <fieldset v-if="mode === 'dns'" class="renewal-credentials">
      <legend>DNS 凭据</legend>
      <p v-if="draft.provider === policy?.provider">全部留空时保留已保存的凭据。替换时请填写全部凭据。</p>
      <div class="renewal-fields">
        <a-form-item v-for="field in fields" :key="field.name" :label="field.label" :html-for="'certificate-renewal-' + field.name"
          :required="credentialRequired">
          <a-input v-if="field.name === 'region'" id="certificate-renewal-region" v-model:value="credentials.region"
            placeholder="例如 cn-north-4" :maxlength="64" autocomplete="off" :disabled="busy" />
          <a-input-password v-else :id="'certificate-renewal-' + field.name" v-model:value="credentials[field.name]" :maxlength="256"
            autocomplete="new-password" :visibility-toggle="false" :disabled="busy" />
        </a-form-item>
      </div>
    </fieldset>
    <h3>证书设置</h3>
    <DomainSigningFields ref="signing" :provider="draft.provider" :policy="policy" :has-certificate="hasCertificate"
      :disabled="busy" @dirty="signingChanged = $event" />
    <div class="renewal-editor-actions">
      <a-button :disabled="busy" @click="emit('cancel')">取消</a-button>
      <a-button type="primary" html-type="submit" :loading="busy">保存续签配置</a-button>
    </div>
  </a-form>
</template>

<style scoped>
.renewal-editor { display: grid; grid-template-columns: minmax(0, 1fr); gap: 16px; }
.renewal-editor > .ant-form-item { margin: 0; }
.renewal-editor h3 { margin: 0; font-size: 16px; }
.renewal-editor h3:not(:first-of-type) { border-top: 1px solid var(--console-border); padding-top: 18px; }
.renewal-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.renewal-fields > .ant-form-item { min-inline-size: 0; margin: 0; }
.renewal-fields :deep(.ant-input-number) { width: 100%; }
.renewal-fields > :only-child { grid-column: 1 / -1; }
.renewal-credentials {
  min-inline-size: 0;
  margin: 0;
  padding: 4px 14px 14px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface-muted);
}
.renewal-credentials legend {
  inline-size: auto;
  padding-inline: 5px;
  margin-block-end: 8px;
  color: var(--console-text);
  font-size: 14px;
  font-weight: 600;
}
.renewal-credentials p { margin: 0 0 12px; color: var(--console-muted); }
.retry-hint { margin: 0; color: var(--console-muted); line-height: 1.6; }
.renewal-toggle { display: flex; align-items: center; gap: 14px; min-block-size: 36px; }
.renewal-editor-actions {
  display: flex;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 10px;
  padding-block-start: 16px;
  border-block-start: 1px solid var(--console-border);
}
@media (max-width: 480px) {
  .renewal-fields { grid-template-columns: minmax(0, 1fr); }
}
</style>
