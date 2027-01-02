<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import { useConsole } from '../store'
import { getEndpointCredentials, updateEndpoint, type EndpointCredentialStatus, type EndpointDraft, type EndpointNode } from './api'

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

function openActivity() {
  window.location.hash = '#/console/activity'
  emit('close')
}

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
      <a-tab-pane key="key" tab="Endpoint 密钥" :disabled="saving">
        <a-spin :spinning="credentialsLoading">
          <a-alert type="warning" show-icon message="登记密钥只在创建时显示一次" description="服务端以加密形式保存登记密钥，不在详情接口回显明文。请将创建响应中的 registration_key 写入 Endpoint 主机，再使用 root.pem 完成首次领证。" />
          <a-alert v-if="credentialsError" class="credential-status" type="error" show-icon :message="credentialsError" />
          <a-descriptions v-if="credentials" class="credential-status" bordered :column="1" size="small">
            <a-descriptions-item label="登记密钥">{{ credentials.registration_key.available ? '由服务端受控提供' : '部署材料提供，服务端不保存' }}</a-descriptions-item>
            <a-descriptions-item label="密钥回显">{{ credentials.download_allowed ? '允许按权限下载' : '不可用，避免暴露长期凭据' }}</a-descriptions-item>
            <a-descriptions-item label="密钥轮换">{{ credentials.rotation_allowed ? '可操作' : '待 Endpoint 身份绑定控制面后启用' }}</a-descriptions-item>
            <a-descriptions-item label="原因">{{ credentials.reason }}</a-descriptions-item>
          </a-descriptions>
        </a-spin>
      </a-tab-pane>
      <a-tab-pane key="deployment" tab="配置与证书" :disabled="saving">
        <a-spin :spinning="credentialsLoading">
          <a-alert type="info" show-icon message="Endpoint 证书在节点本地轮换" description="Endpoint 使用 PQC root.pem 申请服务端签发的设备证书，证书链、候选密钥和传输口令保存在 Endpoint 数据目录。管理台不提供明文证书包下载。" />
          <div class="material-list"><div><b>根 CA</b><span>{{ credentials?.root_ca.available ? '已登记，可按权限使用' : '部署时提供 root.pem，服务端不保存' }}</span></div><div><b>设备证书</b><span>{{ credentials?.certificate.available ? '由在线控制会话使用，证书内容不回显' : (endpoint.status === 'online' ? '等待身份材料上报' : '等待 Endpoint 在线领证') }}</span></div><div><b>配置同步</b><span>在线后由服务端控制会话下发</span></div></div>
        </a-spin>
      </a-tab-pane>
      <a-tab-pane key="security" tab="安全组" :disabled="saving">
        <SecurityBindingEditor :id="endpoint.id" resource="endpoint" :can-bind="canBindSecurity" :can-configure="false"
          @saving="securitySaving = $event" @dirty="securityDirty = $event" />
      </a-tab-pane>
      <a-tab-pane key="sessions" tab="活动会话" :disabled="saving">
        <a-alert type="info" show-icon message="Endpoint 入口会话" description="活动列表会显示已上报的入口端点和客户端连接。客户端直连 Endpoint 或服务端中继的路径标识，必须由真实数据面上报后才会显示。" />
        <ActiveLinks v-if="canReadActivity" :mappings="state.mappings" :device-label="id => state.devices.find(device => device.id === id)?.label ?? id" :endpoint="endpoint.id" />
        <a-empty v-else description="当前账号没有查看活动会话的权限" />
      </a-tab-pane>
      <a-tab-pane key="certificate" tab="证书轮换" :disabled="saving">
          <a-alert type="warning" show-icon message="证书由 Endpoint 本地轮换" description="Endpoint 登记编号已与设备证书接入身份绑定。证书轮换仍由 Endpoint 使用登记密钥和 root.pem 发起，管理台不回显私钥或证书内容。" />
      </a-tab-pane>
      <a-tab-pane key="logs" tab="Endpoint 日志" :disabled="saving">
        <a-alert type="info" show-icon message="日志由 Endpoint 本地采集" description="Endpoint 日志不会在服务端伪造。控制会话接通设备日志上报后，日志查询入口会在此显示。" />
        <a-button v-if="canReadActivity" @click="openActivity">查看连接活动</a-button>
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
