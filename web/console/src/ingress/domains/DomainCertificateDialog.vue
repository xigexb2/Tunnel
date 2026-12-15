<script setup lang="ts">
import { computed, ref } from 'vue'
import { TabPane as ATabPane, Tabs as ATabs } from 'ant-design-vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { useCompactContent } from '../../layout/useCompactContent'
import type { PublicDomain } from '../public-api'
import DomainCertificateForm from './DomainCertificateForm.vue'
import DomainRenewalPanel from './DomainRenewalPanel.vue'
import CertificateDownload from './CertificateDownload.vue'
import CertificateHistory from './CertificateHistory.vue'
import DomainIssuanceLogs from './DomainIssuanceLogs.vue'

const props = defineProps<{ domain: PublicDomain; otherHosts: string[]; canManage: boolean }>()
const emit = defineEmits<{ close: []; changed: []; renewed: [] }>()
const tab = ref('renewal')
const compact = useCompactContent()
const busy = ref(false)
const manualDirty = ref(false)
const renewalDirty = ref(false)
const pending = ref(false)
// 订单等待工作线程领取时日志仍为空，保留策略轮询直到任务结束。
const watchPolicy = computed(() => tab.value === 'renewal' || (tab.value === 'logs' && pending.value))
const dateTime = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' })
const expiry = computed(() => props.domain.certificate ? dateTime.format(props.domain.certificate.expires_at * 1000) : undefined)
</script>

<template>
  <BusinessDrawer title="业务 TLS 证书" :description="domain.host" :width="660" :busy="busy"
    :dirty="canManage && (manualDirty || renewalDirty)" @close="emit('close')">
    <template #summary>
      <dl v-if="domain.certificate" class="compact-card__facts certificate-details">
        <div><dt>当前证书有效期至</dt><dd>{{ expiry }}</dd></div>
        <div><dt>SHA-256 指纹</dt><dd><code>{{ domain.certificate.fingerprint }}</code></dd></div>
      </dl>
      <a-tag v-else class="certificate-empty">未配置证书</a-tag>
      <CertificateDownload v-if="canManage && domain.certificate" :key="domain.certificate.fingerprint"
        :host="domain.host" :certificate="domain.certificate" :disabled="busy" @busy="busy = $event" @refresh="emit('renewed')" />
    </template>
    <a-tabs v-model:active-key="tab" :tab-bar-gutter="compact ? 12 : undefined">
      <a-tab-pane key="renewal" :tab="compact ? '自动签发' : '自动签发与续签'" :disabled="busy && tab !== 'renewal'">
        <DomainRenewalPanel :host="domain.host" :other-hosts="otherHosts" :active="watchPolicy" :can-manage="canManage"
          :certificate-uploaded-at="domain.certificate?.uploaded_at" @busy="busy = $event" @dirty="renewalDirty = $event"
          @pending="pending = $event" @renewed="emit('renewed')" />
      </a-tab-pane>
      <a-tab-pane key="logs" tab="签发日志" :disabled="busy && tab !== 'logs'">
        <DomainIssuanceLogs :host="domain.host" :active="tab === 'logs'" :pending="pending" @issued="emit('renewed')" />
      </a-tab-pane>
      <a-tab-pane v-if="canManage" key="manual" tab="手动上传" :disabled="busy && tab !== 'manual'">
        <DomainCertificateForm :domain="domain" @busy="busy = $event" @dirty="manualDirty = $event" @changed="emit('changed')" />
      </a-tab-pane>
      <a-tab-pane v-if="canManage" key="history" tab="历史证书" :disabled="busy && tab !== 'history'">
        <CertificateHistory :host="domain.host" :current="domain.certificate?.fingerprint" :active="tab === 'history'"
          :busy="busy" @busy="busy = $event" />
      </a-tab-pane>
    </a-tabs>
  </BusinessDrawer>
</template>

<style scoped>
.certificate-details {
  grid-template-columns: minmax(120px, 1fr) minmax(0, 2fr);
  gap: 14px 20px;
  padding: 14px 16px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface-muted);
}
.certificate-details dd { margin-block-start: 4px; }
.certificate-details code { font-size: 12px; overflow-wrap: anywhere; }
.certificate-empty { margin: 4px 0 0; }
@media (max-width: 480px) {
  .certificate-details { grid-template-columns: minmax(0, 1fr); }
}
</style>
