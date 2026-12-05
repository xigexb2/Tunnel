<script setup lang="ts">
import { computed, ref } from 'vue'
import { TabPane as ATabPane, Tabs as ATabs } from 'ant-design-vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import type { PublicDomain } from '../public-api'
import DomainCertificateForm from './DomainCertificateForm.vue'
import DomainRenewalPanel from './DomainRenewalPanel.vue'

const props = defineProps<{ domain: PublicDomain; canManage: boolean }>()
const emit = defineEmits<{ close: []; changed: []; renewed: [] }>()
const tab = ref(props.canManage ? 'manual' : 'renewal')
const busy = ref(false)
const manualDirty = ref(false)
const renewalDirty = ref(false)
const dateTime = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' })
const expiry = computed(() => props.domain.certificate ? dateTime.format(props.domain.certificate.expires_at * 1000) : undefined)
</script>

<template>
  <BusinessDrawer title="业务 TLS 证书" :description="domain.host" :width="560" :busy="busy"
    :dirty="canManage && (manualDirty || renewalDirty)" @close="emit('close')">
    <template #summary>
      <dl v-if="domain.certificate" class="compact-card__facts certificate-details">
        <div><dt>有效期至</dt><dd>{{ expiry }}</dd></div>
        <div><dt>SHA-256 指纹</dt><dd><code>{{ domain.certificate.fingerprint }}</code></dd></div>
      </dl>
      <a-tag v-else class="certificate-empty">未配置证书</a-tag>
    </template>
    <a-tabs v-model:active-key="tab">
      <a-tab-pane v-if="canManage" key="manual" tab="手动上传" :disabled="busy && tab !== 'manual'">
        <DomainCertificateForm :domain="domain" @busy="busy = $event" @dirty="manualDirty = $event" @changed="emit('changed')" />
      </a-tab-pane>
      <a-tab-pane key="renewal" tab="DNS-01 自动续签" :disabled="busy && tab !== 'renewal'">
        <DomainRenewalPanel :host="domain.host" :active="tab === 'renewal'" :can-manage="canManage"
          :certificate-uploaded-at="domain.certificate?.uploaded_at" @busy="busy = $event" @dirty="renewalDirty = $event"
          @renewed="emit('renewed')" />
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
.certificate-details code { font-size: 12px; }
.certificate-empty { margin: 4px 0 0; }
@media (max-width: 480px) {
  .certificate-details { grid-template-columns: minmax(0, 1fr); }
}
</style>
