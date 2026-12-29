<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import type { Account } from '../../api'
import type { PublicCertificate, PublicCertificateWrite } from './certificate-api'
import { Switch as ASwitch } from 'ant-design-vue'

const props = defineProps<{
  certificate?: PublicCertificate
  accounts: Account[]
  account: Account
  busy: boolean
}>()
const emit = defineEmits<{ save: [input: PublicCertificateWrite]; cancel: [] }>()
const draft = reactive<PublicCertificateWrite>({
  name: props.certificate?.name ?? '',
  owner: props.certificate?.owner ?? props.account.username,
  source: props.certificate?.source ?? 'manual',
  enabled: props.certificate?.enabled ?? true,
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
  emit('save', { name, owner: draft.owner, source: draft.source, enabled: draft.enabled })
}
</script>

<template>
  <a-form :model="draft" layout="vertical" @finish="save">
    <a-form-item label="证书名称" extra="名称仅用于识别证书。签发域名请在签发配置中单独填写。" required>
      <a-input v-model:value="draft.name" :disabled="busy" maxlength="128" placeholder="例如 生产环境业务证书" />
    </a-form-item>
    <a-form-item label="使用账号" required>
      <a-select v-model:value="draft.owner" :options="owners" :disabled="busy || Boolean(certificate)" />
    </a-form-item>
    <a-form-item label="证书来源" required>
      <a-select v-model:value="draft.source" :disabled="busy || Boolean(certificate)"
        :options="[{ value: 'manual', label: '手动上传' }, { value: 'acme', label: 'ACME 自动签发' }]" />
    </a-form-item>
    <a-form-item label="证书状态" extra="禁用后不会影响已关联域名的使用，只禁止新域名关联此证书。">
      <ASwitch v-model:checked="draft.enabled" aria-label="允许新域名关联此证书" :disabled="busy" checked-children="启用" un-checked-children="禁用" />
    </a-form-item>
    <a-alert type="info" show-icon message="保存后在「签发配置」填写最多 100 个域名，首个为主域名。需要部署时，在「域名管理」关联证书。" />
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <div class="certificate-editor-actions">
      <a-button :disabled="busy" @click="emit('cancel')">取消</a-button>
      <a-button type="primary" html-type="submit" :loading="busy">保存证书资源</a-button>
    </div>
  </a-form>
</template>

<style scoped>
.certificate-editor-actions { display: flex; justify-content: flex-end; gap: 10px; margin-block-start: 18px; }
</style>
