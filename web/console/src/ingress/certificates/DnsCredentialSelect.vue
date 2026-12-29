<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, ApiError } from '../../api'
import { paths } from '../../console-paths'
import { dnsProviders, type DnsCredentialRef } from '../domains/certificate-renewal-api'

const props = defineProps<{ fieldId: string; path: string; disabled: boolean; legacy: boolean }>()
const selection = defineModel<DnsCredentialRef>()
const items = ref<DnsCredentialRef[]>([])
const loading = ref(false)
const error = ref('')
const refresh = ref(0)

// 由服务端按证书或域名的所属账号筛选，只获取引用和服务商。
watch([() => props.path, refresh], async ([path], _, cleanup) => {
  const request = new AbortController()
  cleanup(() => request.abort())
  loading.value = true
  error.value = ''
  items.value = []
  try {
    const result = await api<{ items: DnsCredentialRef[] }>(path, 'GET', undefined, request.signal)
    if (!request.signal.aborted) {
      items.value = result.items.filter(item => item.credential_id && Object.hasOwn(dnsProviders, item.provider))
    }
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '读取 DNS 凭据失败，请重试。'
  } finally {
    if (!request.signal.aborted) loading.value = false
  }
}, { immediate: true })

const options = computed(() => items.value.map(item => ({
  value: item.credential_id, label: `${item.credential_id}（${dnsProviders[item.provider].label}）`,
})))
const selected = computed(() => items.value.find(item =>
  item.credential_id === selection.value?.credential_id && item.provider === selection.value?.provider))
const validationError = computed(() => {
  if (loading.value) return '正在读取 DNS 凭据，请稍候。'
  if (error.value) return error.value
  if (selected.value) return ''
  if (selection.value) return '原 DNS 凭据已不可用，请重新选择并保存。'
  if (props.legacy) return '已有配置可继续执行。修改配置时，请选择共享 DNS 凭据后保存。'
  if (!items.value.length) return '所属账号暂无支持 DNS-01 的凭据，请添加后刷新。'
  return '请选择 DNS 凭据。'
})

function select(id: string) {
  selection.value = items.value.find(item => item.credential_id === id)
}

defineExpose({ validationError })
</script>

<template>
  <a-form-item label="DNS 凭据" :html-for="fieldId" required>
    <a-select :id="fieldId" :value="selected?.credential_id" :options="options" :loading="loading"
      show-search option-filter-prop="label" placeholder="按凭据名称或服务商搜索" :disabled="disabled || loading || !items.length"
      @update:value="select" />
    <template #extra>
      <div class="credential-actions">
        <a :href="paths.dnsCredentials" target="_blank" rel="noopener noreferrer">资源 → DNS 凭据</a>
        <a-button type="link" size="small" html-type="button" :disabled="disabled || loading" @click="refresh++">
          {{ error ? '重试' : '刷新列表' }}
        </a-button>
      </div>
      <div v-if="!loading && validationError && (error || legacy || selection || !items.length)"
        :class="{ problem: error }" role="status">{{ validationError }}</div>
    </template>
  </a-form-item>
</template>

<style scoped>
.credential-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.problem { color: var(--console-danger); }
</style>
