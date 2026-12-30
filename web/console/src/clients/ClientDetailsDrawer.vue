<script setup lang="ts">
import { computed, defineAsyncComponent, ref, watch } from 'vue'
import { TabPane as ATabPane, Tabs as ATabs } from 'ant-design-vue'
import type { Client } from '../api'
import type { ConfigurationFilters } from '../history/configuration/api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { useConsole } from '../store'
import ClientCertificateDownload from './ClientCertificateDownload.vue'
import ClientDeleteDialog from './ClientDeleteDialog.vue'
import ClientKeyPanel from './ClientKeyPanel.vue'
import ClientResources from './ClientResources.vue'
import { clientStatus, clientTypeLabel } from './client-types'

const ClientDeployment = defineAsyncComponent(() => import('./deployment/ClientDeployment.vue'))
const ClientFrpProxies = defineAsyncComponent(() => import('./ClientFrpProxies.vue'))
const ClientNeutrinoMappings = defineAsyncComponent(() => import('./neutrino/ClientNeutrinoMappings.vue'))
const DeviceRuntimeDetails = defineAsyncComponent(() => import('../operations/extensions/DeviceRuntimeDetails.vue'))
const ClientWafControl = defineAsyncComponent(() => import('../accounts/security/ClientWafControl.vue'))
const DeviceAccessControl = defineAsyncComponent(() => import('../accounts/DeviceAccessControl.vue'))
const DeviceBandwidth = defineAsyncComponent(() => import('../operations/DeviceBandwidth.vue'))
const DeviceRuntimeExtensions = defineAsyncComponent(() => import('../operations/extensions/DeviceRuntimeExtensions.vue'))
const DeviceRotation = defineAsyncComponent(() => import('../rotation/DeviceRotation.vue'))
const DeviceLogs = defineAsyncComponent(() => import('../history/device-logs/DeviceLogs.vue'))
const ConfigurationHistory = defineAsyncComponent(() => import('../history/configuration/ConfigurationHistory.vue'))
const SecurityBindingEditor = defineAsyncComponent(() => import('../ingress/SecurityBindingEditor.vue'))
const ActiveLinks = defineAsyncComponent(() => import('../operations/active-links/ActiveLinks.vue'))

const props = defineProps<{ client: Client; busy: boolean; sample?: Client['resources'] }>()
const emit = defineEmits<{ close: []; changed: [] }>()
const state = useConsole()
const isNative = computed(() => props.client.client_type === 'native')
const tab = ref(isNative.value ? 'runtime' : 'access')
const saving = ref(false)
const bandwidthDirty = ref(false)
const extensionsDirty = ref(false)
const securityDirty = ref(false)
const deleteOpen = ref(false)
const canConfigure = computed(() => state.can('clients.configure'))
const canDelete = computed(() => state.can('clients.delete'))
const canViewKey = computed(() => state.can('clients.key'))
const canReadLogs = computed(() => state.can('clients.logs'))
const canRotate = computed(() => state.can('page.rotation'))
const canReadHistory = computed(() => state.can('page.configurationHistory'))
const historyScope = computed(() => ({ device: props.client.id }))
const historyFilters = ref<ConfigurationFilters>()

function showHistory(filters: ConfigurationFilters) {
  historyFilters.value = filters
  tab.value = 'history'
}

function deleted() {
  emit('close')
}

watch([canDelete, canViewKey, canReadLogs, canRotate, canReadHistory], () => {
  if (!canDelete.value) deleteOpen.value = false
  if ((!canViewKey.value && ['key', 'deployment'].includes(tab.value)) || (!canReadLogs.value && tab.value === 'logs')
    || (!(canRotate.value || canViewKey.value) && tab.value === 'certificate') || (!canReadHistory.value && tab.value === 'history')) {
    saving.value = false
    tab.value = isNative.value ? 'runtime' : 'access'
  }
})
</script>

<template>
  <BusinessDrawer :title="client.label" description="客户端详情" :width="840" :busy="saving"
    :dirty="bandwidthDirty || extensionsDirty || securityDirty" @close="emit('close')">
    <template #summary>
      <div class="client-summary">
        <span>{{ clientTypeLabel(client.client_type) }}</span>
        <a-tag :color="clientStatus(client).color">{{ clientStatus(client).label }}</a-tag>
        <span>客户端 ID <code>{{ client.id }}</code></span>
      </div>
    </template>
    <a-tabs v-model:active-key="tab" class="client-tabs">
      <a-tab-pane v-if="isNative" key="runtime" tab="运行状态" :disabled="saving && tab !== 'runtime'">
        <ClientResources :sample="sample" details />
        <DeviceRuntimeDetails :device="client" />
      </a-tab-pane>
      <a-tab-pane key="access" tab="管理" :disabled="saving && tab !== 'access'">
        <DeviceAccessControl v-if="tab === 'access'" :device="client" :disabled="saving" @saving="saving = $event" @changed="emit('changed')" />
        <ClientWafControl v-if="tab === 'access' && state.account?.role === 'admin' && state.can('page.security')"
          :key="client.id" :client-id="client.id" :can-manage="state.can('security.manage')" :disabled="saving"
          @saving="saving = $event" />
        <a-button v-if="canDelete" class="client-delete" danger :disabled="busy || saving" @click="deleteOpen = true">
          删除客户端
        </a-button>
      </a-tab-pane>
      <a-tab-pane v-if="canViewKey" key="key" tab="客户端密钥" :disabled="saving">
        <ClientKeyPanel v-if="tab === 'key'" :client="client" editable />
      </a-tab-pane>
      <a-tab-pane v-if="canViewKey" key="deployment" tab="配置与证书" :disabled="saving">
        <ClientDeployment v-if="tab === 'deployment'" :key="client.id" :client-id="client.id" :client-type="client.client_type"
          :can-manage="canConfigure" :mqtt="client.access.type === 'mqtt'" @mqtt-certificate="tab = 'certificate'" />
      </a-tab-pane>
      <a-tab-pane v-if="client.client_type === 'frp'" key="proxies" tab="已注册代理" :disabled="saving">
        <ClientFrpProxies v-if="tab === 'proxies'" :client-id="client.id" />
      </a-tab-pane>
      <a-tab-pane v-if="client.client_type === 'neutrino' || client.has_legacy_neutrino" key="neutrino" tab="中微子映射" :disabled="saving">
        <ClientNeutrinoMappings v-if="tab === 'neutrino'" :client-id="client.id" :legacy="client.has_legacy_neutrino" />
      </a-tab-pane>
      <a-tab-pane key="security" tab="安全组" :disabled="saving && tab !== 'security'">
        <SecurityBindingEditor :id="client.id" resource="client" :client="client" :can-configure="canConfigure"
          :can-bind="canConfigure || state.can('mappings.edit') || state.can('security.manage')"
          @saving="saving = $event" @dirty="securityDirty = $event" />
      </a-tab-pane>
      <a-tab-pane key="sessions" tab="活动会话" :disabled="saving">
        <ActiveLinks :mappings="state.mappings" :device-label="id => state.devices.find(device => device.id === id)?.label ?? id"
          :client="client.id" />
      </a-tab-pane>
      <a-tab-pane v-if="isNative" key="bandwidth" tab="默认限速" :disabled="saving && tab !== 'bandwidth'">
        <DeviceBandwidth :device="client" :can-configure="canConfigure" @saving="saving = $event"
          @dirty="bandwidthDirty = $event" />
      </a-tab-pane>
      <a-tab-pane v-if="isNative" key="extensions" tab="插件与虚拟网络" :disabled="saving && tab !== 'extensions'">
        <DeviceRuntimeExtensions :device="client" :can-configure="canConfigure" :can-read-history="canReadHistory"
          :active="tab === 'extensions'" @saving="saving = $event" @dirty="extensionsDirty = $event" @history="showHistory" />
      </a-tab-pane>
      <a-tab-pane v-if="isNative && (canRotate || canViewKey)" key="certificate" tab="原生证书轮换" :disabled="saving && tab !== 'certificate'">
        <ClientCertificateDownload v-if="tab === 'certificate' && canViewKey" class="certificate-action" :client="client"
          :can-recover="!client.online && state.can('rotation.manage')" />
        <DeviceRotation v-if="tab === 'certificate' && canRotate" :devices="[client]" :initial-device="client.id" fixed-device
          :can-configure="state.can('rotation.manage')" @saving="saving = $event" />
      </a-tab-pane>
      <a-tab-pane v-if="isNative && canReadLogs" key="logs" tab="客户端日志" :disabled="saving">
        <DeviceLogs v-if="tab === 'logs'" :device="client" />
      </a-tab-pane>
      <a-tab-pane v-if="canReadHistory" key="history" tab="配置记录" :disabled="saving">
        <ConfigurationHistory v-if="tab === 'history'" :initial-filters="historyFilters" :locked-filters="historyScope" />
      </a-tab-pane>
    </a-tabs>
    <ClientDeleteDialog v-if="deleteOpen && canDelete" :clients="[client]" @changed="emit('changed')"
      @deleted="deleted" @close="deleteOpen = false" />
  </BusinessDrawer>
</template>

<style scoped>
.client-summary { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; overflow-wrap: anywhere; }
.client-summary :deep(.ant-tag) { margin-inline-end: 0; }
.client-delete { margin-block-start: 20px; }
.certificate-action { margin-block-end: 16px; }
@media (max-width: 767px) {
  .client-tabs :deep(.ant-tabs-nav-list) {
    flex-wrap: wrap;
    gap: 4px 6px;
    min-inline-size: 0;
    transform: none !important;
  }
  .client-tabs :deep(.ant-tabs-nav-wrap::before),
  .client-tabs :deep(.ant-tabs-nav-wrap::after),
  .client-tabs :deep(.ant-tabs-nav-operations),
  .client-tabs :deep(.ant-tabs-ink-bar) { display: none; }
  .client-tabs :deep(.ant-tabs-tab) { margin: 0; padding: 0; }
  .client-tabs :deep(.ant-tabs-tab-btn) { padding: 9px 10px; border-radius: 6px; }
  .client-tabs :deep(.ant-tabs-tab-active .ant-tabs-tab-btn) { background: var(--console-surface-muted); }
}
</style>
