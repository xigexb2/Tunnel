<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Switch as ASwitch } from 'ant-design-vue'
import { dnsProviders, type DnsCredentials, type DnsProvider, type RenewalPolicy, type RenewalPolicyInput } from './certificate-renewal-api'

const props = defineProps<{ policy?: RenewalPolicy; available: boolean; busy: boolean }>()
const emit = defineEmits<{ save: [input: RenewalPolicyInput & { credentials?: DnsCredentials }]; cancel: [] }>()
const options = Object.entries(dnsProviders).map(([value, item]) => ({ value, label: item.label }))
const draft = reactive<RenewalPolicyInput>({
  provider: props.policy?.provider ?? 'cloudflare',
  email: props.policy?.email ?? '',
  enabled: props.available && (props.policy?.enabled ?? true),
  revision: props.policy?.revision ?? 0,
})
const credentials = ref<DnsCredentials>({})
const error = ref('')
const fields = computed(() => dnsProviders[draft.provider].fields)
const credentialRequired = computed(() => draft.provider !== props.policy?.provider)

watch(() => draft.provider, () => {
  credentials.value = {}
  error.value = ''
})

function save() {
  if (props.busy) return
  const email = draft.email.trim()
  const completed = fields.value.map(({ name }) => credentials.value[name] ?? '')
  const replacing = credentialRequired.value || completed.some(Boolean)
  error.value = ''
  if (!/^[!-~]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(email) || email.split('@').length !== 2) {
    error.value = '请输入有效的 ACME 联系邮箱'
    return
  }
  if (replacing && !completed.every(value => /^[!-~]{1,256}$/.test(value))) {
    error.value = '请填写此服务商要求的全部凭据，凭据不能包含空格'
    return
  }
  const replacement = replacing ? Object.fromEntries(fields.value.map(({ name }, index) => [name, completed[index]])) : undefined
  emit('save', { ...draft, email, enabled: props.available && draft.enabled, credentials: replacement })
}
</script>

<template>
  <a-form layout="vertical" @submit="save">
    <a-alert v-if="error" type="error" show-icon :message="error" class="renewal-editor-error" />
    <a-form-item label="DNS 服务商" html-for="certificate-renewal-provider" required>
      <a-select id="certificate-renewal-provider" v-model:value="draft.provider" :options="options" :disabled="busy" />
    </a-form-item>
    <a-form-item label="ACME 联系邮箱" html-for="certificate-renewal-email" required>
      <a-input id="certificate-renewal-email" v-model:value="draft.email" inputmode="email" autocomplete="email"
        :maxlength="254" :disabled="busy" />
    </a-form-item>
    <div v-if="!credentialRequired" class="renewal-credential-note">留空保留已保存的凭据。替换时请填写全部凭据。</div>
    <a-form-item v-for="field in fields" :key="field.name" :label="field.label" :html-for="'certificate-renewal-' + field.name"
      :required="credentialRequired">
      <a-input-password :id="'certificate-renewal-' + field.name" v-model:value="credentials[field.name]" :maxlength="256"
        autocomplete="new-password" :visibility-toggle="false" :disabled="busy" />
    </a-form-item>
    <a-form-item label="启用自动续签" html-for="certificate-renewal-enabled">
      <ASwitch id="certificate-renewal-enabled" v-model:checked="draft.enabled" aria-label="启用自动续签" :disabled="busy || !available" />
    </a-form-item>
    <a-space wrap>
      <a-button type="primary" html-type="submit" :loading="busy">保存续签配置</a-button>
      <a-button :disabled="busy" @click="emit('cancel')">取消</a-button>
    </a-space>
  </a-form>
</template>

<style scoped>
.renewal-editor-error, .renewal-credential-note { margin-block-end: 12px; }
.renewal-credential-note { color: var(--console-muted); }
</style>
