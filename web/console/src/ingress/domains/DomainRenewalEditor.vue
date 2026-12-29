<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Switch as ASwitch } from 'ant-design-vue'
import { defaultMaxRetries } from './acme-options'
import { renewalCredentialsPath, type DnsCredentialRef, type RenewalPolicy, type RenewalPolicyInput, type RenewalWrite } from './certificate-renewal-api'
import DnsCredentialSelect from '../certificates/DnsCredentialSelect.vue'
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
const extraInput = ref('')
const extraInitial = JSON.stringify(extra.value)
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
const picker = ref<InstanceType<typeof DnsCredentialSelect>>()
const legacy = !!props.policy && props.policy.provider !== 'http01' && !props.policy.credential_id
const credential = ref<DnsCredentialRef | undefined>(props.policy?.credential_id && props.policy.provider !== 'http01'
  ? { provider: props.policy.provider, credential_id: props.policy.credential_id } : undefined)
const mode = computed({
  get: () => draft.provider === 'http01' ? 'http' : 'dns',
  set: value => {
    draft.provider = value === 'http' && !wildcard.value ? 'http01' : credential.value?.provider ?? 'cloudflare'
  },
})
watch(wildcard, value => { if (value) mode.value = 'dns' }, { immediate: true })
const error = ref('')
const feedback = ref<HTMLElement>()
watch(credential, value => {
  if (value) draft.provider = value.provider
  error.value = ''
}, { flush: 'sync' })
watch(error, value => { if (value) feedback.value?.focus() }, { flush: 'post' })
const initial = { ...draft }
const dirty = computed(() => draft.provider !== initial.provider || draft.email.trim() !== initial.email
  || signingChanged.value || maxRetries.value !== initialRetries || Boolean(extraInput.value.trim())
  || JSON.stringify(extra.value) !== extraInitial
  || draft.renew_before_days !== initial.renew_before_days || (props.available && draft.enabled !== initial.enabled)
  || (mode.value === 'dns' && credential.value?.credential_id !== (props.policy?.credential_id ?? undefined)))
watch(dirty, value => emit('dirty', value), { immediate: true })

watch(() => draft.provider, () => {
  error.value = ''
})

function normalizeDomain(value: string) {
  return value.replace(/[\u200B\u200C\u200D\u2060\uFEFF]/gu, '').trim()
    .replace(/^["'“”‘’]+|["'“”‘’]+$/gu, '').replace(/[。\.]+$/u, '').toLowerCase()
}

function splitDomains(value: string) {
  return value
    .split(/[\s,，|｜;；、]+/u)
    .map(normalizeDomain)
    .filter(Boolean)
}

function domainScope(value: string) {
  const name = value.replace(/^\*\./u, '')
  const labels = name.split('.').filter(Boolean)
  return labels.length >= 2 ? labels.slice(-2).join('.') : ''
}

function addDomains(value: string) {
  let reachedLimit = false
  for (const name of splitDomains(value)) {
    if (extra.value.some(item => item.toLowerCase() === name)) continue
    if (extra.value.length >= 99) {
      reachedLimit = true
      break
    }
    extra.value.push(name)
  }
  if (reachedLimit) error.value = '附加域名最多 99 个，超出的内容未加入'
  return !reachedLimit
}

function addExtraInput() {
  if (!extraInput.value.trim()) return true
  const accepted = addDomains(extraInput.value)
  if (accepted) extraInput.value = ''
  return accepted
}

function pasteExtra(event: ClipboardEvent) {
  event.preventDefault()
  const value = event.clipboardData?.getData('text') ?? ''
  if (addDomains(value)) {
    extraInput.value = ''
  } else {
    // 超出数量上限时保留未完全加入的原始内容，便于用户调整后再次提交。
    extraInput.value = value
  }
}

function removeDomain(index: number) {
  extra.value.splice(index, 1)
}

function save() {
  if (props.busy || !signing.value) return
  if (extraInput.value.trim() && !addExtraInput()) return
  const email = draft.email.trim()
  error.value = ''
  if (extra.value.length > 99) {
    error.value = '附加域名最多 99 个'
    return
  }
  const primaryScope = domainScope(props.host)
  if (extra.value.some(name => !primaryScope || domainScope(name) !== primaryScope)) {
    error.value = '附加域名必须与主域名属于同一注册域名'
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
  const selected = mode.value === 'dns' ? credential.value : undefined
  if (mode.value === 'dns' && (!selected || picker.value?.validationError !== '')) {
    error.value = picker.value?.validationError || '请选择 DNS 凭据。'
    return
  }
  try {
    const input = signing.value.validate()
    input.options.max_retries = maxRetries.value
    input.options.additional_domains = extra.value.slice()
    emit('save', { ...draft, ...input, email, enabled: props.available && draft.enabled, credential_id: selected?.credential_id })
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
    <a-form-item label="附加域名" html-for="acme-extra"
      :extra="'可粘贴多个域名，已添加 ' + extra.length + ' / 99。支持换行、空格、制表符、中英文逗号、分号和竖线。'">
      <div class="extra-domain-editor">
        <div class="extra-domain-input">
          <a-textarea id="acme-extra" v-model:value="extraInput" :disabled="busy" :rows="2"
            placeholder="输入或粘贴域名，例如 *.api.example.com、www.example.net" @paste="pasteExtra"
            @keydown.enter.exact.prevent="addExtraInput" />
          <a-button :disabled="busy || !extraInput.trim()" @click="addExtraInput">添加</a-button>
        </div>
        <ol v-if="extra.length" class="extra-domain-list" aria-label="已添加的附加域名">
          <li v-for="(name, index) in extra" :key="name">
            <span>{{ name }}</span>
            <button type="button" :aria-label="'移除 ' + name" :disabled="busy" @click="removeDomain(index)">×</button>
          </li>
        </ol>
        <p v-else class="extra-domain-empty">可选。附加域名会和主域名共用一张证书。</p>
      </div>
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
      <DnsCredentialSelect v-if="mode === 'dns'" ref="picker" v-model="credential" field-id="certificate-renewal-credential"
        :path="renewalCredentialsPath(host)" :disabled="busy" :legacy="legacy" />
    </div>
    <a-alert v-if="mode === 'http'" type="info" show-icon message="HTTP-01 通过公网 80 端口验证域名。如使用反向代理，请保留 Host 和请求路径并转发至 Tunnel HTTP 入口。"
      :description="policy && policy.provider !== 'http01' ? '保存后此域名将不再使用 DNS 凭据。' : undefined" />
    <h3>证书设置</h3>
    <DomainSigningFields ref="signing" :provider="draft.provider" :policy="policy" :has-certificate="hasCertificate"
      :disabled="busy" @dirty="signingChanged = $event" />
    <div class="renewal-editor-actions">
      <a-button :disabled="busy" @click="emit('cancel')">取消</a-button>
      <a-button type="primary" html-type="submit" :loading="busy">保存</a-button>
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
.retry-hint { margin: 0; color: var(--console-muted); line-height: 1.6; }
.extra-domain-editor { display: grid; gap: 10px; }
.extra-domain-input { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px; align-items: stretch; }
.extra-domain-input :deep(.ant-input) { resize: vertical; }
.extra-domain-input .ant-btn { align-self: end; min-inline-size: 64px; }
.extra-domain-list {
  display: grid;
  gap: 6px;
  max-block-size: 220px;
  margin: 0;
  padding: 8px;
  overflow: auto;
  border: 1px solid var(--console-border);
  border-radius: 8px;
  background: var(--console-surface-muted);
  list-style: none;
}
.extra-domain-list li {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-block-size: 32px;
  padding-inline: 8px;
  border-radius: 6px;
  color: var(--console-text);
  overflow-wrap: anywhere;
}
.extra-domain-list li:hover { background: var(--console-surface); }
.extra-domain-list button {
  flex: 0 0 auto;
  inline-size: 24px;
  block-size: 24px;
  padding: 0;
  border: 0;
  border-radius: 50%;
  color: var(--console-muted);
  background: transparent;
  font-size: 20px;
  line-height: 1;
  cursor: pointer;
}
.extra-domain-list button:hover { color: var(--console-danger); background: var(--console-danger-bg); }
.extra-domain-list button:disabled { cursor: not-allowed; opacity: .5; }
.extra-domain-empty { margin: 0; color: var(--console-muted); }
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
  .extra-domain-input { grid-template-columns: minmax(0, 1fr); }
  .extra-domain-input .ant-btn { inline-size: 100%; }
}
</style>
