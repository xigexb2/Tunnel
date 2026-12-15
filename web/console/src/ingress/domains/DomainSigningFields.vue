<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { Checkbox as ACheckbox, RadioGroup as ARadioGroup } from 'ant-design-vue'
import { algorithms, minimumTtl, signingDraft, validateOptions, type SigningInput } from './acme-options'
import { authorityDraft, authorityInput } from './acme-authority'
import AcmeAuthorityFields from './AcmeAuthorityFields.vue'
import type { RenewalPolicy, RenewalPolicyInput } from './certificate-renewal-api'

const props = defineProps<{
  provider: RenewalPolicyInput['provider']; policy?: RenewalPolicy; hasCertificate: boolean; disabled: boolean
}>()
const emit = defineEmits<{ dirty: [value: boolean] }>()
const options = reactive(signingDraft(props.policy?.options))
const override = ref(!!options.authority)
const authority = ref(authorityDraft(options.authority, props.policy?.eab_configured))
const nameservers = ref(options.dns_resolvers.join(', '))
const advanced = ref<HTMLDetailsElement>()
const reading = ref(false)
const key = ref('')
const keyError = ref('')
const retained = computed(() => props.policy?.custom_key_configured && props.policy.options?.key_source === 'custom')
const sources = computed(() => [
  { label: '随机生成', value: 'random' },
  { label: '复用当前私钥', value: 'reuse', disabled: !props.hasCertificate },
  { label: '自定义私钥', value: 'custom' },
])
const algorithmOptions = algorithms.map(value => ({ label: value, value }))
const authorities = [{ label: '继承全局设置', value: false }, { label: '单独设置', value: true }]
const ttl = computed(() => minimumTtl(props.provider))
const fingerprint = () => JSON.stringify([options, nameservers.value, override.value, override.value && authority.value])
const initial = fingerprint()
watch(() => !!key.value || fingerprint() !== initial, value => emit('dirty', value))
watch(() => options.key_source, () => {
  key.value = ''
  keyError.value = ''
})

async function readKey(event: Event) {
  const input = event.currentTarget as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  reading.value = true
  key.value = ''
  keyError.value = ''
  try {
    if (file.size > 16384) throw new Error()
    const pem = await file.text()
    if (!/^-----BEGIN (?:EC |RSA )?PRIVATE KEY-----/.test(pem)) throw new Error()
    key.value = pem
  } catch {
    keyError.value = '请选择不超过 16 KiB 的未加密 PEM 私钥文件'
    input.value = ''
  } finally {
    reading.value = false
  }
}

function validate(): SigningInput {
  const source = options.key_source
  if (source === 'reuse' && !props.hasCertificate) throw new Error('复用私钥需要先配置当前证书')
  if (source === 'custom' && (reading.value || keyError.value || (!key.value && !retained.value))) {
    throw new Error(keyError.value || (reading.value ? '正在读取私钥，请稍后保存' : '请上传自定义私钥'))
  }
  const selected = override.value ? authorityInput(authority.value) : { authority: null, eab: undefined }
  try {
    return {
      options: { ...validateOptions(options, props.provider, nameservers.value), authority: selected.authority },
      eab: selected.eab,
      custom_private_key_pem: source === 'custom' && key.value ? key.value : undefined,
    }
  } catch (error) {
    if (advanced.value) advanced.value.open = true
    throw error
  }
}
defineExpose({ validate })
</script>

<template>
  <section class="signing" aria-label="证书签发参数">
    <div class="pair">
      <a-form-item label="私钥来源" html-for="key-source" required>
        <a-select id="key-source" v-model:value="options.key_source" :options="sources" :disabled="disabled || reading" />
      </a-form-item>
      <a-form-item label="私钥算法" html-for="key-algorithm" required
        :extra="options.key_source === 'random' ? undefined : '须与私钥实际算法和位数一致。'">
        <a-select id="key-algorithm" v-model:value="options.key_algorithm" :options="algorithmOptions" :disabled="disabled" />
      </a-form-item>
    </div>
    <a-form-item v-if="options.key_source === 'custom'" label="自定义私钥（PEM）" html-for="custom-key"
      :extra="retained ? '留空保留已保存的私钥，选择文件后替换。' : '仅支持未加密的 PEM 私钥，最多 16 KiB。'"
      :required="!retained" :help="keyError || undefined" :validate-status="keyError ? 'error' : undefined">
      <input id="custom-key" type="file" accept=".key,.pem" :disabled="disabled || reading" @change="readKey" />
    </a-form-item>
    <a-form-item label="签发机构" required>
      <ARadioGroup v-model:value="override" :options="authorities" :disabled="disabled" aria-label="签发机构" />
    </a-form-item>
    <AcmeAuthorityFields v-if="override" v-model="authority" :disabled="disabled" />
    <details ref="advanced" class="advanced">
      <summary>高级设置</summary>
      <div class="settings">
        <div class="pair">
          <a-form-item label="证书有效期（小时）" html-for="acme-validity" extra="1 至 8760 小时，实际有效期由机构决定。">
            <a-input-number id="acme-validity" v-model:value="options.validity_hours" :disabled="disabled" placeholder="机构默认" />
          </a-form-item>
          <a-form-item label="首选证书链" html-for="acme-chain">
            <a-input id="acme-chain" v-model:value="options.preferred_chain" :maxlength="128" placeholder="机构默认" :disabled="disabled" />
          </a-form-item>
          <a-form-item label="ACME 配置文件（Profile）" html-for="acme-profile">
            <a-input id="acme-profile" v-model:value="options.profile" :maxlength="64" placeholder="机构默认" :disabled="disabled" />
          </a-form-item>
        </div>
        <div class="flags">
          <ACheckbox v-model:checked="options.omit_common_name" :disabled="disabled">省略通用名称（CN）</ACheckbox>
          <ACheckbox v-model:checked="options.disable_ari" :disabled="disabled">禁用续签建议（ARI）</ACheckbox>
        </div>
        <template v-if="provider !== 'http01'">
          <a-form-item label="DNS 解析服务器" html-for="acme-resolvers" extra="最多 4 个 IPv4 地址，可附加端口，用逗号分隔。">
            <a-input id="acme-resolvers" v-model:value="nameservers" :disabled="disabled" placeholder="例如 1.1.1.1:53, 8.8.8.8" />
          </a-form-item>
          <div class="pair">
            <a-form-item label="DNS 等待时间（秒）" html-for="acme-wait">
              <a-input-number id="acme-wait" v-model:value="options.dns_wait_seconds" :disabled="disabled" placeholder="1 至 300" />
            </a-form-item>
            <a-form-item label="DNS 超时时间（秒）" html-for="acme-timeout">
              <a-input-number id="acme-timeout" v-model:value="options.dns_timeout_seconds" :disabled="disabled" placeholder="1 至 300" />
            </a-form-item>
            <a-form-item label="DNS 记录 TTL（秒）" html-for="acme-ttl" :extra="ttl + ' 至 86400 秒，实际限制取决于套餐。'">
              <a-input-number id="acme-ttl" v-model:value="options.dns_ttl_seconds" :disabled="disabled" placeholder="服务商默认" />
            </a-form-item>
          </div>
          <ACheckbox v-model:checked="options.disable_cname" :disabled="disabled">禁用 CNAME 跟随</ACheckbox>
        </template>
      </div>
    </details>
  </section>
</template>

<style scoped>
.signing, .settings { display: grid; gap: 16px; min-inline-size: 0; }
.signing :deep(.ant-form-item) { margin: 0; min-inline-size: 0; }
.signing :deep(.ant-input-number) { width: 100%; }
.pair { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.flags { display: flex; flex-wrap: wrap; gap: 10px 14px; }
.advanced { border: 1px solid var(--console-border); border-radius: 10px; min-inline-size: 0; }
.advanced summary { cursor: pointer; padding: 12px 14px; font-weight: 600; }
.settings { padding: 0 14px 16px; }
input[type=file] { max-width: 100%; }
@media (max-width: 520px) { .pair { grid-template-columns: minmax(0, 1fr); } }
</style>
