<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { useConsole } from '../store'
import { getEndpointCredentials, updateEndpoint, type EndpointCredentialStatus, type EndpointDraft, type EndpointNode } from './api'
import EndpointKeyPanel from './EndpointKeyPanel.vue'

const DeviceRotation = defineAsyncComponent(() => import('../rotation/DeviceRotation.vue'))
const DeviceLogs = defineAsyncComponent(() => import('../history/device-logs/DeviceLogs.vue'))
const SecurityBindingEditor = defineAsyncComponent(() => import('../ingress/SecurityBindingEditor.vue'))
const EndpointWafControl = defineAsyncComponent(() => import('./EndpointWafControl.vue'))
const ConfigurationHistory = defineAsyncComponent(() => import('../history/configuration/ConfigurationHistory.vue'))
const ActiveLinks = defineAsyncComponent(() => import('../operations/active-links/ActiveLinks.vue'))

const props = defineProps<{
  endpoint: EndpointNode
  canManage: boolean
}>()
const emit = defineEmits<{ close: []; changed: [endpoint: EndpointNode] }>()
const state = useConsole()
const tab = ref('runtime')
const saving = ref(false)
const securitySaving = ref(false)
const securityDirty = ref(false)
const wafSaving = ref(false)
const draft = ref<EndpointDraft>({ name: props.endpoint.name, address: props.endpoint.address, enabled: props.endpoint.enabled })
const credentials = ref<EndpointCredentialStatus>()
const credentialsLoading = ref(false)
const credentialsError = ref('')
const initialDraft = ref(JSON.stringify(draft.value))
const dirty = computed(() => JSON.stringify(draft.value) !== initialDraft.value)
const canReadHistory = computed(() => state.can('page.configurationHistory'))
// 活动连接接口按映射页面授权，使用与后端 active-links 路由一致的权限判断。
const canReadActivity = computed(() => state.can('page.mappings') || state.can('page.public'))
const canBindSecurity = computed(() => state.can('endpoints.manage') || state.can('security.manage'))
// Endpoint WAF 接口沿用客户端 WAF 的管理员限制，避免普通角色看到必然返回 403 的开关。
const canManageWaf = computed(() => state.account?.role === 'admin' && state.can('security.manage'))

function statusLabel(endpoint: EndpointNode) {
  if (!endpoint.enabled) return '已停用'
  if (endpoint.status === 'online') return '在线'
  if (endpoint.status === 'draining') return '排空中'
  return '离线'
}

async function save() {
  const name = draft.value.name.trim()
  const address = draft.value.address.trim()
  if (!name || !address) {
    message.error('请填写 Endpoint 名称和控制面地址')
    return
  }
  saving.value = true
  try {
    const endpoint = await updateEndpoint(props.endpoint.id, { name, address, enabled: draft.value.enabled })
    draft.value = { name: endpoint.name, address: endpoint.address, enabled: endpoint.enabled }
    initialDraft.value = JSON.stringify(draft.value)
    message.success('Endpoint 配置已保存')
    emit('changed', endpoint)
  } catch (error) {
    message.error(error instanceof Error ? error.message : 'Endpoint 配置保存失败')
  } finally {
    saving.value = false
  }
}

const canReadLogs = computed(() => state.can('clients.logs'))
const canRotate = computed(() => state.can('page.rotation'))
const device = computed(() => ({
  id: props.endpoint.id, label: props.endpoint.name, online: props.endpoint.status === 'online',
}))
const certificateStatus = computed(() => {
  const cert = credentials.value?.certificate
  if (!cert) return '尚未读取'
  if (cert.revoked) return '已吊销'
  if (!cert.generation) return '尚未签发'
  return '第 ' + cert.generation + ' 代 · ' + (cert.available ? '有效' : '已过期')
})

async function loadCredentials() {
  credentialsLoading.value = true
  credentialsError.value = ''
  try {
    credentials.value = await getEndpointCredentials(props.endpoint.id)
  } catch (error) {
    credentialsError.value = error instanceof Error ? error.message : '身份材料状态加载失败'
  } finally {
    credentialsLoading.value = false
  }
}

onMounted(() => { void loadCredentials() })
</script>

<template>
  <BusinessDrawer :open="true" :title="endpoint.name" description="Endpoint 详情" :width="840"
    :busy="saving || securitySaving || wafSaving" :dirty="dirty || securityDirty" @close="emit('close')">
    <template #summary>
      <div class="endpoint-summary">
        <span>流量入口节点</span>
        <a-tag :color="endpoint.enabled ? (endpoint.status === 'online' ? 'green' : 'default') : 'red'">{{ statusLabel(endpoint) }}</a-tag>
        <span>Endpoint ID <code>{{ endpoint.id }}</code></span>
      </div>
    </template>
    <a-tabs v-model:active-key="tab" class="endpoint-tabs">
      <a-tab-pane key="runtime" tab="运行状态" :disabled="saving">
        <a-descriptions bordered :column="1" size="small">
          <a-descriptions-item label="状态">{{ statusLabel(endpoint) }}</a-descriptions-item>
          <a-descriptions-item label="控制面地址"><code>{{ endpoint.address }}</code></a-descriptions-item>
          <a-descriptions-item label="活动监听">{{ endpoint.active_listeners }}</a-descriptions-item>
          <a-descriptions-item label="活动连接">{{ endpoint.active_connections }}</a-descriptions-item>
          <a-descriptions-item label="能力">{{ endpoint.capabilities?.join('、') || '等待 Endpoint 完成认证和能力上报' }}</a-descriptions-item>
        </a-descriptions>
          <a-alert class="runtime-note" type="info" show-icon message="运行态以已认证 Endpoint 控制会话为准" description="Endpoint 控制会话必须同时通过设备证书和登记编号校验，未登记或未上报的数据不会伪装成在线。" />
      </a-tab-pane>
      <a-tab-pane key="access" tab="管理" :disabled="saving">
        <a-form :model="draft" layout="vertical" @finish="save">
          <a-form-item label="节点名称" required><a-input v-model:value="draft.name" maxlength="120" show-count :disabled="!canManage" /></a-form-item>
          <a-form-item label="控制面地址" required><a-input v-model:value="draft.address" maxlength="255" :disabled="!canManage" /></a-form-item>
          <a-form-item label="接入开关" extra="关闭后拒绝新的端口组和公网业务绑定。"><a-switch v-model:checked="draft.enabled" :disabled="!canManage" /></a-form-item>
          <a-button v-if="canManage" type="primary" :loading="saving" :disabled="!dirty" aria-label="保存 Endpoint 管理配置" @click="save">保存</a-button>
        </a-form>
        <EndpointWafControl v-if="canManageWaf" :endpoint-id="endpoint.id" :can-manage="canManageWaf" :disabled="saving" @saving="wafSaving = $event" />
      </a-tab-pane>
      <a-tab-pane v-if="canManage" key="key" tab="Endpoint 密钥" :disabled="saving">
        <EndpointKeyPanel :endpoint="endpoint" :editable="canManage" />
      </a-tab-pane>
      <a-tab-pane key="deployment" tab="配置与证书" :disabled="saving">
        <a-spin :spinning="credentialsLoading">
          <a-alert type="info" show-icon message="Endpoint 证书在节点本地轮换" description="Endpoint 使用 PQC root.pem 申请服务端签发的设备证书，证书链、候选密钥和传输口令保存在 Endpoint 数据目录。管理台不提供明文证书包下载。" />
          <a-alert v-if="credentialsError" type="error" show-icon :message="credentialsError" />
          <div class="material-list">
            <div><b>根 CA</b><span>部署时提供服务端签发体系对应的 root.pem</span></div>
            <div><b>设备证书</b><span>{{ certificateStatus }}</span></div>
            <div><b>配置同步</b><span>{{ device.online ? '已建立控制连接' : '重连后同步最新配置' }}</span></div>
          </div>
          <a-button :loading="credentialsLoading" @click="loadCredentials">刷新证书状态</a-button>
        </a-spin>
      </a-tab-pane>
      <a-tab-pane key="security" tab="安全组" :disabled="saving">
        <SecurityBindingEditor :id="endpoint.id" resource="endpoint" :can-bind="canBindSecurity" :can-configure="false"
          @saving="securitySaving = $event" @dirty="securityDirty = $event" />
      </a-tab-pane>
      <a-tab-pane key="sessions" tab="活动会话" :disabled="saving">
        <a-alert type="info" show-icon message="Endpoint 入口会话" description="查看当前端点上的客户端直连与服务端中继会话。" />
        <ActiveLinks v-if="canReadActivity" :mappings="state.mappings" :device-label="id => state.devices.find(device => device.id === id)?.label ?? id" :endpoint="endpoint.id" />
        <a-empty v-else description="当前账号没有查看活动会话的权限" />
      </a-tab-pane>
      <a-tab-pane v-if="canRotate" key="certificate" tab="证书轮换" :disabled="saving && tab !== 'certificate'">
        <DeviceRotation v-if="tab === 'certificate'" :devices="[device]" :initial-device="endpoint.id" fixed-device
          :can-configure="canManage && state.can('rotation.manage')" @saving="saving = $event" />
      </a-tab-pane>
      <a-tab-pane v-if="canReadLogs" key="logs" tab="端点日志" :disabled="saving">
        <DeviceLogs v-if="tab === 'logs'" :device="device" />
      </a-tab-pane>
      <a-tab-pane v-if="canReadHistory" key="history" tab="配置记录" :disabled="saving">
        <ConfigurationHistory :locked-filters="{ endpoint: endpoint.id }" />
      </a-tab-pane>
    </a-tabs>
  </BusinessDrawer>
</template>

<style scoped>
.endpoint-summary { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; overflow-wrap: anywhere; }
.endpoint-summary :deep(.ant-tag) { margin-inline-end: 0; }
.runtime-note, .credential-status, .material-list { margin-block-start: 16px; }
.material-list { display: grid; gap: 10px; }
.material-list > div { display: flex; justify-content: space-between; gap: 16px; padding: 12px 14px; border: 1px solid var(--console-border); border-radius: 8px; }
.material-list span { color: var(--console-muted); text-align: end; }
@media (max-width: 767px) {
  .endpoint-tabs :deep(.ant-tabs-nav-list) { flex-wrap: wrap; gap: 4px 6px; min-inline-size: 0; transform: none !important; }
  .endpoint-tabs :deep(.ant-tabs-nav-wrap::before), .endpoint-tabs :deep(.ant-tabs-nav-wrap::after), .endpoint-tabs :deep(.ant-tabs-nav-operations), .endpoint-tabs :deep(.ant-tabs-ink-bar) { display: none; }
  .endpoint-tabs :deep(.ant-tabs-tab) { margin: 0; padding: 0; }
  .endpoint-tabs :deep(.ant-tabs-tab-btn) { padding: 9px 10px; border-radius: 6px; }
  .endpoint-tabs :deep(.ant-tabs-tab-active .ant-tabs-tab-btn) { background: var(--console-surface-muted); }
  .material-list > div { display: grid; gap: 4px; }
  .material-list span { text-align: start; }
}
</style>
