<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import type { Account } from '../../api'
import type { PublicDomain } from '../public-api'
import type { PublicCertificate, PublicCertificateWrite } from './certificate-api'

const props = defineProps<{
  certificate?: PublicCertificate
  domains: PublicDomain[]
  accounts: Account[]
  account: Account
  busy: boolean
}>()
const emit = defineEmits<{ save: [input: PublicCertificateWrite]; cancel: [] }>()
const draft = reactive<PublicCertificateWrite>({
  name: props.certificate?.name ?? '',
  owner: props.certificate?.owner ?? props.account.username,
  source: props.certificate?.source ?? 'manual',
  domain_hosts: props.certificate?.domain_hosts.slice() ?? [],
})
const error = ref('')
const owners = computed(() => [...new Set([props.account.username, ...props.accounts.map(item => item.username)])]
  .map(username => ({ value: username, label: username })))
const domainOptions = computed(() => props.domains
  .filter(domain => domain.owner === draft.owner)
  .map(domain => ({ value: domain.host, label: domain.host })))
const selectedDomains = computed(() => new Set(draft.domain_hosts))

watch(() => draft.owner, owner => {
  const allowed = new Set(props.domains.filter(domain => domain.owner === owner).map(domain => domain.host))
  draft.domain_hosts = draft.domain_hosts.filter(host => allowed.has(host))
})

function save() {
  error.value = ''
  const name = draft.name.trim()
  if (!name) {
    error.value = '请输入证书名称'
    return
  }
  if (!draft.owner) {
    error.value = '请选择证书所属账号'
    return
  }
  if (!draft.domain_hosts.length) {
    error.value = '至少选择一个关联域名'
    return
  }
  emit('save', { name, owner: draft.owner, source: draft.source, domain_hosts: [...selectedDomains.value] })
}
</script>

<template>
  <a-form layout="vertical" @submit.prevent="save">
    <a-form-item label="证书名称" required>
      <a-input v-model:value="draft.name" :disabled="busy" maxlength="128" placeholder="例如 xigexb.top 业务证书" />
    </a-form-item>
    <a-form-item label="使用账号" required>
      <a-select v-model:value="draft.owner" :options="owners" :disabled="busy || Boolean(certificate)" />
    </a-form-item>
    <a-form-item label="证书来源" required>
      <a-select v-model:value="draft.source" :disabled="busy || Boolean(certificate)"
        :options="[{ value: 'manual', label: '手动上传' }, { value: 'acme', label: 'ACME 自动签发' }]" />
    </a-form-item>
    <a-form-item label="关联域名" required extra="一个证书可以关联多个同一账号的域名。">
      <a-select v-model:value="draft.domain_hosts" mode="multiple" show-search option-filter-prop="label"
        :options="domainOptions" :disabled="busy" placeholder="选择已登记的域名" />
    </a-form-item>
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
