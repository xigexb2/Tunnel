<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import type { Account } from '../../api'
import type { PublicCertificate, PublicCertificateSource, PublicCertificateWrite } from './certificate-api'
import { RadioGroup as ARadioGroup, Switch as ASwitch } from 'ant-design-vue'

const props = defineProps<{
  certificate?: PublicCertificate
  accounts: Account[]
  account: Account
  busy: boolean
}>()
const emit = defineEmits<{ save: [input: PublicCertificateWrite]; cancel: [] }>()
const draft = reactive({
  name: props.certificate?.name ?? '',
  owner: props.certificate?.owner ?? props.account.username,
  source: props.certificate?.source,
  enabled: props.certificate?.enabled ?? true,
})
const types: { value: PublicCertificateSource; label: string }[] = [
  { value: 'manual', label: '手动上传' },
  { value: 'acme', label: '自动签发（ACME）' },
]
const typeLabel = computed(() => types.find(item => item.value === props.certificate?.source)?.label)
const guidance = computed(() => {
  if (props.certificate) return '证书类型创建后不可更改。'
  if (draft.source === 'manual') return '保存后将打开上传窗口，请准备 PEM 证书链和对应的未加密私钥。'
  if (draft.source === 'acme') return '保存后将打开签发配置。可填写最多 100 个域名，第一个为主域名。'
  return '请选择证书类型，创建后不可更改。'
})
const error = ref('')
const owners = computed(() => [...new Set([props.account.username, ...props.accounts.map(item => item.username)])]
  .map(username => ({ value: username, label: username })))
function save() {
  if (props.busy) return
  error.value = ''
  const name = draft.name.trim()
  if (!name) {
    error.value = '请输入证书名称'
    return
  }
  if (new TextEncoder().encode(name).length > 128) {
    error.value = '证书名称最多 128 字节，请缩短名称后重试'
    return
  }
  if (!draft.owner) {
    error.value = '请选择证书所属账号'
    return
  }
  const source = props.certificate?.source ?? draft.source
  if (source !== 'manual' && source !== 'acme') {
    error.value = '请选择证书类型'
    return
  }
  emit('save', { name, owner: draft.owner, source, enabled: draft.enabled })
}
</script>

<template>
  <a-form :model="draft" layout="vertical" @finish="save">
    <a-form-item label="证书名称" extra="名称仅用于识别证书，可以与域名不同。" required>
      <a-input v-model:value="draft.name" :disabled="busy" maxlength="128" placeholder="例如 生产环境业务证书" />
    </a-form-item>
    <a-form-item label="使用账号" required>
      <a-select v-model:value="draft.owner" :options="owners" :disabled="busy || Boolean(certificate)" />
    </a-form-item>
    <a-form-item label="证书类型" :required="!certificate" :extra="guidance">
      <span v-if="certificate">{{ typeLabel }}</span>
      <ARadioGroup v-else v-model:value="draft.source" aria-label="证书类型" :disabled="busy"
        :options="types" @change="error = ''" />
    </a-form-item>
    <a-form-item label="证书状态" extra="禁用后不会影响已关联域名的使用，只禁止新域名关联此证书。">
      <ASwitch v-model:checked="draft.enabled" aria-label="允许新域名关联此证书" :disabled="busy" checked-children="启用" un-checked-children="禁用" />
    </a-form-item>
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <div class="certificate-editor-actions">
      <a-button :disabled="busy" @click="emit('cancel')">取消</a-button>
      <a-button type="primary" html-type="submit" :loading="busy">保存</a-button>
    </div>
  </a-form>
</template>

<style scoped>
.certificate-editor-actions { display: flex; justify-content: flex-end; gap: 10px; margin-block-start: 18px; }
</style>
