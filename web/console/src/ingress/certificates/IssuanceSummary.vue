<script setup lang="ts">
import { computed } from 'vue'
import { formatDateTime } from '../../display/date-time'
import type { CertificateIssuanceConfig } from './certificate-api'

const props = defineProps<{
  name: string
  config?: CertificateIssuanceConfig
  status?: string
  loading: boolean
  disabled: boolean
}>()
defineEmits<{ refresh: [] }>()
const failureMessages: Record<string, string> = {
  credential: '请检查 DNS 凭据和权限。',
  provider: '请检查域名解析、验证方式和服务商权限。',
  timeout: '签发超时，请检查域名解析和验证路径。',
  certificate: '签发结果未通过证书校验。',
  unavailable: '签发服务暂不可用，请稍后重试。',
}
const statusColor = computed(() => {
  if (!props.config?.enabled) return
  if (['scheduled', 'running'].includes(props.config.status)) return 'processing'
  if (props.config.status === 'succeeded') return 'green'
  if (props.config.status === 'failed' || props.config.status === 'exhausted') return 'red'
})
</script>

<template>
  <section class="issuance-summary" aria-label="签发状态" aria-live="polite">
    <div class="summary-line">
      <strong>{{ name }}</strong>
      <a-tag v-if="config" :color="statusColor">{{ config.enabled ? status : '已停用' }}</a-tag>
      <a-button v-if="config" size="small" :disabled="disabled" :loading="loading" @click="$emit('refresh')">刷新状态</a-button>
    </div>
    <template v-if="config">
      <div v-if="config.last_attempt_at || (config.enabled && (config.renewal_at || config.next_attempt_at))" class="summary-line times">
        <span v-if="config.enabled && config.renewal_at">续签时间 {{ formatDateTime(config.renewal_at) }}</span>
        <span v-else-if="config.enabled && config.status === 'failed' && config.next_attempt_at">下次自动重试 {{ formatDateTime(config.next_attempt_at) }}</span>
        <span v-if="config.last_attempt_at">最近尝试 {{ formatDateTime(config.last_attempt_at) }}</span>
      </div>
      <span v-if="config.enabled && config.manual_retry_at" class="times">可再次签发 {{ formatDateTime(config.manual_retry_at) }}（保护期 5 分钟）</span>
      <a-alert v-if="config.last_error" type="warning" show-icon
        :message="failureMessages[config.last_error] ?? '签发失败，请检查域名和验证配置。'" />
    </template>
  </section>
</template>

<style scoped>
.issuance-summary { display: grid; min-inline-size: 0; gap: 8px; }
.summary-line { display: flex; align-items: center; flex-wrap: wrap; gap: 6px 12px; }
.summary-line strong { min-inline-size: 0; overflow-wrap: anywhere; }
.summary-line button { margin-inline-start: auto; }
.summary-line :deep(.ant-tag) { margin: 0; }
.times { color: var(--console-muted); font-size: 12px; font-variant-numeric: tabular-nums; }
</style>
