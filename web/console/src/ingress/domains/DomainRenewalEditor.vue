<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Switch as ASwitch } from 'ant-design-vue'
import { dnsProviders, type DnsCredentials, type DnsProvider, type RenewalPolicy, type RenewalPolicyInput } from './certificate-renewal-api'

const props = defineProps<{ policy?: RenewalPolicy; available: boolean; busy: boolean }>()
const emit = defineEmits<{ save: [input: RenewalPolicyInput & { credentials?: DnsCredentials }]; dirty: [value: boolean]; cancel: [] }>()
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
const replacingCredentials = computed(() => Object.values(credentials.value).some(Boolean))
const credentialRequired = computed(() => draft.provider !== props.policy?.provider || replacingCredentials.value)
const initial = { ...draft }
const dirty = computed(() => draft.provider !== initial.provider || draft.email.trim() !== initial.email
  || (props.available && draft.enabled !== initial.enabled) || replacingCredentials.value)
watch(dirty, value => emit('dirty', value), { immediate: true })

watch(() => draft.provider, () => {
  credentials.value = {}
  error.value = ''
})

function save() {
  if (props.busy) return
  const email = draft.email.trim()
  const replacing = credentialRequired.value
  error.value = ''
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
      if (!value || !/^[!-~]{1,256}$/.test(value)) {
        error.value = !value ? `请输入 ${field.label}` : `请检查 ${field.label}，使用 1 至 256 个不含空格的可见字符`
        return
      }
    }
  }
  const replacement = replacing ? Object.fromEntries(fields.value.map(({ name }) => [name, credentials.value[name]])) : undefined
  emit('save', { ...draft, email, enabled: props.available && draft.enabled, credentials: replacement })
}
</script>

<template>
  <a-form layout="vertical" class="renewal-editor" @submit="save">
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <div class="renewal-fields">
      <a-form-item label="DNS 服务商" html-for="certificate-renewal-provider" required>
        <a-select id="certificate-renewal-provider" v-model:value="draft.provider" :options="options" :disabled="busy" />
      </a-form-item>
      <a-form-item label="ACME 联系邮箱" html-for="certificate-renewal-email" required>
        <a-input id="certificate-renewal-email" v-model:value="draft.email" inputmode="email" autocomplete="email"
          :maxlength="254" placeholder="例如 ops@example.net" :disabled="busy" />
      </a-form-item>
    </div>
    <fieldset class="renewal-credentials">
      <legend>DNS 凭据</legend>
      <p v-if="draft.provider === policy?.provider">全部留空时保留已保存的凭据。替换时请填写全部凭据。</p>
      <div class="renewal-fields">
        <a-form-item v-for="field in fields" :key="field.name" :label="field.label" :html-for="'certificate-renewal-' + field.name"
          :required="credentialRequired">
          <a-input-password :id="'certificate-renewal-' + field.name" v-model:value="credentials[field.name]" :maxlength="256"
            autocomplete="new-password" :visibility-toggle="false" :disabled="busy" />
        </a-form-item>
      </div>
    </fieldset>
    <div class="renewal-toggle">
      <label for="certificate-renewal-enabled">启用自动续签</label>
      <ASwitch id="certificate-renewal-enabled" v-model:checked="draft.enabled" aria-label="启用自动续签" :disabled="busy || !available" />
    </div>
    <div class="renewal-editor-actions">
      <a-button :disabled="busy" @click="emit('cancel')">取消</a-button>
      <a-button type="primary" html-type="submit" :loading="busy">保存续签配置</a-button>
    </div>
  </a-form>
</template>

<style scoped>
.renewal-editor { display: grid; gap: 18px; }
.renewal-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.renewal-fields > .ant-form-item { min-inline-size: 0; margin: 0; }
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
