<script setup lang="ts">
import { SERVER_PROVIDER } from './operations/server-provider'
import SignInForm from './accounts/SignInForm.vue'
import VerificationField from './accounts/VerificationField.vue'
import { computed, defineAsyncComponent, ref, watch } from 'vue'
import { Tabs as ATabs, TabPane as ATabPane, Modal } from 'ant-design-vue'
import BusinessDrawer from './layout/BusinessDrawer.vue'
import zhCN from 'ant-design-vue/es/locale/zh_CN'
import { useConsoleState } from './useConsoleState'
import BrandLogo from './brand/BrandLogo.vue'
import { useConsoleAppearance } from './brand/useConsoleAppearance'
import { useConsoleBrand } from './brand/useConsoleBrand'
import ConsoleIcon from './layout/ConsoleIcon.vue'
import ConsoleShell from './layout/ConsoleShell.vue'
import ClientList from './clients/ClientList.vue'
import ClientKeyDialog from './clients/ClientKeyDialog.vue'
import DdnsManagement from './clients/DdnsManagement.vue'
import TunnelMetrics from './TunnelMetrics.vue'
import ProxyDiagnostics from './operations/ProxyDiagnostics.vue'
import MappingTable from './operations/MappingTable.vue'
import MappingDetailsDrawer from './operations/mapping-list/MappingDetailsDrawer.vue'
import MappingRelayField from './operations/MappingRelayField.vue'
import ClientAccessFields from './clients/mqtt/AccessFields.vue'
import MappingCompressionField from './operations/MappingCompressionField.vue'
import NativePortField from './ingress/NativePortField.vue'
import NativeProxyProtocolField from './ingress/NativeProxyProtocolField.vue'
import MappingTargetAddress from './operations/mapping-editor/MappingTargetAddress.vue'
import MappingTypePicker from './operations/mapping-editor/MappingTypePicker.vue'
import NativeTargetFields from './operations/mapping-editor/NativeTargetFields.vue'
import VisitorSourceFields from './operations/mapping-editor/VisitorSourceFields.vue'
import type { MappingType } from './operations/mapping-fields'

const MappingDisableDialog = defineAsyncComponent(() => import('./operations/MappingDisableDialog.vue'))
const MappingVersionDialog = defineAsyncComponent(() => import('./operations/MappingVersionDialog.vue'))
const PortResources = defineAsyncComponent(() => import('./ingress/PortResources.vue'))
const TargetPresets = defineAsyncComponent(() => import('./target-presets/TargetPresets.vue'))
const SecurityGroups = defineAsyncComponent(() => import('./ingress/SecurityGroups.vue'))
const ProtocolCatalog = defineAsyncComponent(() => import('./operations/ProtocolCatalog.vue'))
const PublicIngress = defineAsyncComponent(() => import('./ingress/PublicIngress.vue'))
const PublicDomains = defineAsyncComponent(() => import('./ingress/domains/PublicDomains.vue'))
const RouteIngressList = defineAsyncComponent(() => import('./ingress/route/RouteIngressList.vue'))
const TrafficHistory = defineAsyncComponent(() => import('./history/TrafficHistory.vue'))
const ActivityLog = defineAsyncComponent(() => import('./history/ActivityLog.vue'))
const AuditHistory = defineAsyncComponent(() => import('./history/AuditHistory.vue'))
const ConfigurationHistory = defineAsyncComponent(() => import('./history/configuration/ConfigurationHistory.vue'))
const JobOperations = defineAsyncComponent(() => import('./history/JobOperations.vue'))
const RotationCenter = defineAsyncComponent(() => import('./rotation/RotationCenter.vue'))
const NotificationCenter = defineAsyncComponent(() => import('./notifications/NotificationCenter.vue'))
const NotificationTemplates = defineAsyncComponent(() => import('./notifications/NotificationTemplates.vue'))
const ActiveLinks = defineAsyncComponent(() => import('./operations/active-links/ActiveLinks.vue'))
const SshGatewayAccess = defineAsyncComponent(() => import('./operations/SshGatewayAccess.vue'))
const AccountAdministration = defineAsyncComponent(() => import('./accounts/AccountAdministration.vue'))
const RolePermissions = defineAsyncComponent(() => import('./accounts/RolePermissions.vue'))
const TwoFactorSettings = defineAsyncComponent(() => import('./accounts/TwoFactorSettings.vue'))
const LoginSecurity = defineAsyncComponent(() => import('./accounts/security/LoginSecurity.vue'))
const OperationsMonitor = defineAsyncComponent(() => import('./monitoring/OperationsMonitor.vue'))
const AlertEventRecords = defineAsyncComponent(() => import('./monitoring/AlertEventRecords.vue'))
const SystemLogRecords = defineAsyncComponent(() => import('./monitoring/SystemLogRecords.vue'))
const AlertRuleSettings = defineAsyncComponent(() => import('./monitoring/AlertRuleSettings.vue'))
const SystemSettings = defineAsyncComponent(() => import('./settings/SystemSettings.vue'))
const GeoXSettings = defineAsyncComponent(() => import('./security/geox/GeoXSettings.vue'))
const DownloadProxies = defineAsyncComponent(() => import('./settings/proxies/DownloadProxies.vue'))
const CompatClients = defineAsyncComponent(() => import('./compat-clients/CompatClients.vue'))
const MqttRelayResources = defineAsyncComponent(() => import('./clients/mqtt/relay/MqttRelayResources.vue'))
const rulesOpen = ref(false)
const eventsVersion = ref(0)
const ActivityOverview = defineAsyncComponent(() => import('./overview/ActivityOverview.vue'))

const {
  state, panel, visiblePanels, rotationDevice, dialog, dialogDirty, canSubmitDialog, error, busy, loginForm, newAccount,
  loginCaptcha, captchaAnswer, captchaRequired, captchaLoading, captchaError, refreshLoginCaptcha, requiresLoginCode,
  newDevice, createdClient, change, passwordVerification, updateTwoFactorStatus, isAdmin, titles, mapping, mappingProvider,
  mappingTargetAddress, mappingTargetProtocol, mappingTargetIdleMs, mappingTargetAdapter,
  source, ingressProtocol, accessMode,
  ingress, udpMode, udpPolicy, mappingDetail, mappingDetailTab, detailMetrics, native,
  portHint, publicPort, editingMapping, originalNativeMapping,
  currentNativePort,
  clientOptions, nativeClients, typeOptions, label, refresh, selectPanel, configurationFilters, showConfigurationHistory, perform, login, logout, submit,
  openDevice, openMapping, retryMapping, toggle,
  mappingVersionsPath, versionMapping, disablingMappingPath, disablingMapping,
} = useConsoleState()
const mappingTab = ref<MappingType | 'activeLinks'>('native')
const routeTab = ref<'http' | 'websocket'>('http')
const chooseMappingType = ref(false)
const routeCreateRevision = ref(0)
const webRouteCreateRevision = ref(0)
const serverDirect = computed(() => ingress.value === 'native' && mapping.provider === SERVER_PROVIDER)
const providerTitle = computed(() => ingress.value === 'native' ? '转发方式' : '目标客户端')
const nativeMappings = computed(() => state.mappings.filter(row => row.port != null))
const visitorMappings = computed(() => state.mappings.filter(row => row.port == null))
const currentOwner = computed(() => state.account?.username ?? '')
function showMappingHealth(row: import('./api').Mapping) {
  mappingDetail.value = row
  mappingDetailTab.value = 'backends'
}

function openSecurityActivity(groupId: string) {
  const query = new URLSearchParams({ security_group_id: groupId })
  window.history.pushState(null, '', '/console/activity?' + query)
  window.dispatchEvent(new PopStateEvent('popstate'))
}

function startMapping(type: MappingType, routeMode: 'http' | 'websocket') {
  if (!state.can('mappings.create') || (type === 'native' && !native.value)) return
  if (type === 'visitor' && !state.can('mappings.configureVisitors')) return
  if (type === 'route' && routeMode === 'http' && !(state.can('page.public') && state.can('public.manage'))) return
  chooseMappingType.value = false
  if (type === 'native') {
    mappingTab.value = 'native'
    openMapping()
  } else if (type === 'route') {
    mappingTab.value = 'route'
    routeTab.value = routeMode
    if (routeMode === 'http') webRouteCreateRevision.value += 1
    else routeCreateRevision.value += 1
  } else {
    mappingTab.value = 'visitor'
    openMapping(undefined, 'visitor')
  }
}
watch([panel, () => state.account?.username], () => {
  Modal.destroyAll()
  rulesOpen.value = false
  mappingTab.value = 'native'
  chooseMappingType.value = false
  routeCreateRevision.value = 0
  webRouteCreateRevision.value = 0
  routeTab.value = 'http'
})
const { antTheme: consoleTheme, isDark, toggleTheme } = useConsoleAppearance()
const { appearance, loading: appearanceLoading, setAppearance, loadAppearance } = useConsoleBrand(isDark)
</script>

<template>
  <a-config-provider :locale="zhCN" :theme="consoleTheme">
    <main v-if="state.phase !== 'ready'" class="entry">
      <section class="login" aria-labelledby="console-login-title">
        <div class="login-brand">
          <h1 id="console-login-title" class="login-brand-title">
            <BrandLogo :appearance="appearance" />
          </h1>
          <button type="button" class="login-theme" :aria-label="isDark ? '切换浅色模式' : '切换深色模式'" @click="toggleTheme">
            <ConsoleIcon :name="isDark ? 'sun' : 'moon'" />
          </button>
        </div>
        <a-alert v-if="error" :message="error" type="error" show-icon />
        <SignInForm v-if="state.phase === 'login'" v-model:captcha-answer="captchaAnswer" :form="loginForm" :busy="busy"
          :requires-code="requiresLoginCode" :captcha="loginCaptcha" :captcha-required="captchaRequired"
          :captcha-loading="captchaLoading" :captcha-error="captchaError" @sign-in="login" @refresh-captcha="refreshLoginCaptcha" />
        <a-form v-else-if="state.phase === 'change'" name="first-password" :model="change" layout="vertical" @finish="submit">
          <a-alert message="首次登录需要修改密码" type="info" show-icon />
          <VerificationField id="change-current-password" v-model="change.current" :use-code="state.account?.two_factor_enabled"
            :busy="busy" password-label="当前密码" />
          <a-form-item label="新密码" name="password" required><a-input-password id="change-new-password" v-model:value="change.password" autocomplete="new-password" /></a-form-item>
          <a-button type="primary" html-type="submit" block :loading="busy" :disabled="!passwordVerification || !change.password">更新密码</a-button>
          <a-button type="link" block @click="logout">返回登录</a-button>
        </a-form>
        <a-spin v-else-if="state.phase === 'loading'" />
        <a-button v-else @click="perform(refresh)">重新连接</a-button>
      </section>
    </main>
    <ConsoleShell v-else :panel="panel" :title="panel ? titles[panel] : undefined" :username="state.account?.username" :visible-panels="visiblePanels" :appearance="appearance"
      :two-factor-enabled="state.account?.two_factor_enabled"
      @select="key => selectPanel({ key })" @password="dialog = 'password'" @two-factor="dialog = 'twoFactor'" @logout="logout">
        <div :key="state.account?.username" class="content">
          <div v-if="panel === 'mappings' && state.can('mappings.create')
              || panel === 'accounts' && state.can('accounts.manage')" class="page-title console-page-actions">
            <a-button type="primary" @click="panel === 'mappings' ? (chooseMappingType = true) : (dialog = 'account')">
              <template #icon><span aria-hidden="true" class="create-symbol">+</span></template>
              {{ panel === 'mappings' ? '新建映射' : '新建用户' }}
            </a-button>
          </div>
          <a-alert v-if="error" :message="error" type="error" show-icon closable @close="error = ''" />
          <a-spin v-if="!state.permissionsReady" />
          <a-alert v-else-if="!panel" type="info" show-icon message="当前账号暂无可访问的功能" />
          <TunnelMetrics v-if="panel === 'mappings' || panel === 'diagnostics'" :status="state.status" />
          <ActivityOverview v-if="panel === 'overview'" :status="state.status" :mappings="state.mappings" :devices="state.devices"
            :observed-at="state.statusObservedAt" :request-ms="state.statusRequestMs" :refreshing="busy"
            @refresh="perform(() => refresh(true))" @navigate="key => selectPanel({ key })" @mapping="mappingDetail = $event"
            @failures="showConfigurationHistory({ phase: 'failed' })" />
          <OperationsMonitor v-else-if="panel === 'monitoring'">
            <template #actions>
              <a-button v-if="state.can('page.notifications') && state.can('notifications.manage')" @click="rulesOpen = true">
                <ConsoleIcon name="bell" /> 告警规则
              </a-button>
            </template>
            <AlertEventRecords :revision="eventsVersion" />
            <SystemLogRecords v-if="state.can('monitoring.logs')" :can-manage="state.can('monitoring.manageLogs')" />
            <AlertRuleSettings v-if="rulesOpen && state.can('page.notifications') && state.can('notifications.manage')"
              :devices="state.devices" :mappings="state.mappings" :is-admin="isAdmin"
              @close="rulesOpen = false" @changed="eventsVersion++" />
          </OperationsMonitor>
          <a-tabs v-else-if="panel === 'mappings'" v-model:active-key="mappingTab">
            <a-tab-pane key="native" tab="原生穿透">
              <MappingTable :mappings="nativeMappings" :devices="state.devices" :busy="busy" :observed-at="state.statusObservedAt" :public-port="publicPort"
                :device-label="label" @detail="mappingDetail = $event" @health="showMappingHealth"
                @edit="openMapping" @toggle="toggle"
                @refresh="perform(() => refresh())" @updated="perform(() => refresh(true))" />
            </a-tab-pane>
            <a-tab-pane key="route" tab="路由穿透">
              <a-tabs v-if="state.can('page.public') && state.account" v-model:active-key="routeTab">
                <a-tab-pane key="http" tab="业务路由">
                  <PublicIngress :account="state.account" :devices="nativeClients" :can-configure="state.can('public.manage')"
                    :create-revision="webRouteCreateRevision" @history="showConfigurationHistory"
                    @domains="selectPanel({ key: 'public' })" />
                </a-tab-pane>
                <a-tab-pane key="websocket" tab="WebSocket 转 TCP/UDP">
                  <RouteIngressList :owner="currentOwner" :clients="nativeClients" :create-revision="routeCreateRevision" />
                </a-tab-pane>
              </a-tabs>
              <RouteIngressList v-else :owner="currentOwner" :clients="nativeClients" :create-revision="routeCreateRevision" />
            </a-tab-pane>
            <a-tab-pane key="visitor" tab="访问者穿透">
              <MappingTable :mappings="visitorMappings" :devices="state.devices" :busy="busy" :observed-at="state.statusObservedAt" :public-port="publicPort"
                :device-label="label" @detail="mappingDetail = $event" @edit="openMapping" @toggle="toggle"
                @refresh="perform(() => refresh())" @updated="perform(() => refresh(true))" />
            </a-tab-pane>
            <a-tab-pane v-if="state.can('page.mappings')" key="activeLinks" tab="活动链路">
              <ActiveLinks v-if="mappingTab === 'activeLinks'" :mappings="state.mappings" :device-label="label" />
            </a-tab-pane>
          </a-tabs>
          <ClientList v-else-if="panel === 'clients'" :devices="state.devices" :busy="busy"
            @changed="perform(() => refresh(true))">
            <template v-if="state.can('clients.create')" #actions>
              <a-button type="primary" @click="openDevice">添加客户端</a-button>
            </template>
          </ClientList>
          <DdnsManagement v-else-if="panel === 'ddns'" :devices="state.devices" :can-configure="state.can('clients.configure')" />
          <ProxyDiagnostics v-else-if="panel === 'diagnostics'" :devices="nativeClients" :can-configure="state.can('diagnostics.run')" />
          <PortResources v-else-if="panel === 'ports'" :accounts="state.accounts" :native-enabled="Boolean(native)" />
          <TargetPresets v-else-if="panel === 'targetPresets'"
            :can-manage="state.can('targetPresets.manage')" />
          <SecurityGroups v-else-if="panel === 'security'" :can-configure="state.can('security.manage')" @activity="openSecurityActivity" />
          <ProtocolCatalog v-else-if="panel === 'protocols'" :can-maintain="state.can('protocols.manage')" />
          <PublicDomains v-else-if="panel === 'public' && state.account" :account="state.account"
            :accounts="state.accounts" :can-configure="state.can('public.manage')" />
          <PublicDomains v-else-if="panel === 'certificates' && state.account" :account="state.account"
            :accounts="state.accounts" :can-configure="state.can('public.manage')" view="certificates" />
          <TrafficHistory v-else-if="panel === 'traffic' && state.account" :account="state.account" :accounts="state.accounts" :devices="state.devices" />
          <ActivityLog v-else-if="panel === 'activity'" />
          <AuditHistory v-else-if="panel === 'audit'" />
          <ConfigurationHistory v-else-if="panel === 'configurationHistory'" :initial-filters="configurationFilters" />
          <JobOperations v-else-if="panel === 'jobs'" />
          <NotificationCenter v-else-if="panel === 'notifications'" :is-admin="isAdmin"
            :devices="state.devices" :mappings="state.mappings" />
          <NotificationTemplates v-else-if="panel === 'notificationTemplates'" />
          <RotationCenter v-else-if="panel === 'rotation'" :key="rotationDevice ?? 'rotation'" :devices="nativeClients"
            :initial-device="rotationDevice" :can-configure="state.can('rotation.manage')" :can-view-gateway="isAdmin"
            :can-manage-gateway="isAdmin && state.can('rotation.manage')" />
          <div v-else-if="panel === 'accounts'" class="account-settings">
            <section class="table-panel" aria-label="账号与 SSH 网关访问">
              <AccountAdministration :accounts="state.accounts" :refreshing="busy"
                @refresh="perform(() => refresh())" @changed="perform(() => refresh(true))" />
              <SshGatewayAccess :accounts="state.accounts" />
            </section>
            <RolePermissions />
          </div>
          <LoginSecurity v-else-if="panel === 'securityManagement'" />
          <GeoXSettings v-else-if="panel === 'geox'" />
          <DownloadProxies v-else-if="panel === 'downloadProxies'" />
          <CompatClients v-else-if="panel === 'compatClients'" />
          <MqttRelayResources v-else-if="panel === 'mqttRelays'" />
          <SystemSettings v-else-if="panel === 'systemSettings'" :appearance="appearance" :loading="appearanceLoading"
            :server-version="state.account?.server_version" @updated="setAppearance" @reload="loadAppearance" />
        </div>
    </ConsoleShell>
    <TwoFactorSettings v-if="state.phase === 'ready' && dialog === 'twoFactor'"
      @close="dialog = null" @changed="updateTwoFactorStatus" />
    <MappingDetailsDrawer v-if="mappingDetail" :key="mappingDetail.path"
      :mapping="mappingDetail" :details-tab="mappingDetailTab" :detail-metrics="detailMetrics" :devices="nativeClients" :busy="busy"
      :observed-at="state.statusObservedAt" :native="Boolean(native)" :public-port="publicPort"
      @close="mappingDetail = undefined" @edit="openMapping(mappingDetail, undefined, true)" @retry="retryMapping(mappingDetail)"
      @versions="mappingVersionsPath = mappingDetail.path" @disable="disablingMappingPath = mappingDetail.path"
      @history="showConfigurationHistory" />
    <MappingDisableDialog v-if="disablingMapping && state.can('mappings.edit')" :key="disablingMapping.path" :mapping="disablingMapping"
      @close="disablingMappingPath = undefined" @changed="perform(() => refresh(true))" />
    <MappingVersionDialog v-if="versionMapping" :key="versionMapping.path" :mapping="versionMapping" :can-configure="state.can('mappings.rollback')"
      @close="mappingVersionsPath = undefined" @changed="perform(() => refresh(true))" />
    <MappingTypePicker v-if="chooseMappingType && state.can('mappings.create')" :initial="mappingTab === 'activeLinks' ? 'native' : mappingTab" :native-available="Boolean(native)"
      :initial-route="mappingTab === 'route' ? routeTab : 'http'" :web-available="state.can('page.public') && state.can('public.manage')"
      :visitor-available="state.can('mappings.configureVisitors')"
      @select="startMapping" @close="chooseMappingType = false" />
    <ClientKeyDialog v-if="createdClient && state.can('clients.key')" :client="createdClient" :mqtt="createdClient.mqtt" @close="createdClient = undefined" />
    <BusinessDrawer v-if="dialog !== null && canSubmitDialog" :dirty="dialogDirty"
      :title="dialog === 'mapping' ? (editingMapping ? '编辑穿透映射' : '新建穿透映射') : dialog === 'device' ? '添加客户端' : dialog === 'account' ? '新建用户' : '修改密码'"
      :busy="busy" @close="dialog = null">
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <a-form v-if="dialog === 'mapping'" :model="mapping" layout="vertical" @finish="submit">
        <a-form-item label="名称" name="label" html-for="mapping-label" required><a-input id="mapping-label" v-model:value="mapping.label" :maxlength="120" /></a-form-item>
        <a-form-item label="备注" html-for="mapping-note"><a-textarea id="mapping-note" v-model:value="mapping.note" :maxlength="360" :rows="3" /></a-form-item>
        <a-form-item label="应用全局安全组" extra="关闭后业务不应用普通全局安全组，强制全局安全组仍会生效。">
          <a-switch v-model:checked="mapping.apply_global_security_group" checked-children="应用" un-checked-children="忽略" />
        </a-form-item>
        <a-form-item label="应用所属客户端安全组" extra="关闭后业务不应用所属客户端安全组规则。">
          <a-switch v-model:checked="mapping.apply_client_security_group" checked-children="应用" un-checked-children="忽略" />
        </a-form-item>

        <a-form-item v-if="ingress === 'visitor'" label="映射路径" name="path" html-for="mapping-path" required
          extra="每一段可用英文字母、数字、短横线和下划线。">
          <a-input id="mapping-path" v-model:value="mapping.path" placeholder="例如 dell740-pg" :readonly="editingMapping" />
        </a-form-item>
        <a-form-item v-if="ingress === 'native'" label="入口协议" html-for="mapping-kind" required>
          <a-select id="mapping-kind" aria-label="入口协议" v-model:value="mapping.kind"
            :options="[{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }]" />
        </a-form-item>
        <template v-else>
          <a-form-item label="入口协议" html-for="visitor-ingress-protocol" required>
            <a-select id="visitor-ingress-protocol" v-model:value="ingressProtocol" :disabled="editingMapping"
              :options="[{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }]" />
          </a-form-item>
          <a-form-item label="访问方式" html-for="visitor-access-mode" required>
            <a-select id="visitor-access-mode" v-model:value="accessMode" :disabled="editingMapping" :options="[
              { value: 'relay', label: '网关中继' },
              { value: 'private', label: ingressProtocol === 'tcp' ? '私有中继（STCP）' : '私有中继（SUDP）' },
              { value: 'direct', label: '优先直连（XTCP）', disabled: ingressProtocol !== 'tcp' },
            ]" />
          </a-form-item>
          <VisitorSourceFields v-if="!editingMapping" v-model="source" :devices="nativeClients" :provider="mapping.provider" />
        </template>
        <a-form-item :label="providerTitle" html-for="mapping-provider" required
          :extra="serverDirect ? '网关通过入口协议直接连接目标，无需客户端。' : undefined">
          <a-select id="mapping-provider" :aria-label="providerTitle" :placeholder="ingress === 'native' ? '选择服务器直连或目标客户端' : '请选择目标客户端'" v-model:value="mapping.provider" :options="clientOptions" show-search option-filter-prop="label" />
        </a-form-item>
        <MappingRelayField v-if="!serverDirect" v-model="mapping.relay_protocol" :providers="[mappingProvider]" :disabled="busy" @provider="mapping.provider = $event" />
        <MappingCompressionField v-if="!serverDirect" v-model="mapping.relay_compression" :providers="[mappingProvider]" :disabled="busy" />
        <NativePortField v-if="ingress === 'native'" v-model="mapping.port" :provider="mapping.provider" :kind="mapping.kind"
          :current-port="currentNativePort" :hint="portHint" />
        <MappingTargetAddress v-model:host="mappingTargetAddress.host" v-model:port="mappingTargetAddress.port" />
        <a-form-item v-if="mapping.kind === 'xtcp'" label="目标协议" extra="XTCP 直连使用 TCP 目标。">
          <a-input value="TCP" readonly />
        </a-form-item>
        <NativeTargetFields v-else-if="!serverDirect" :ingress="ingressProtocol" :source-address="true"
          v-model:target="mappingTargetProtocol" v-model:idle-ms="mappingTargetIdleMs" v-model:adapter="mappingTargetAdapter" />
        <NativeProxyProtocolField v-if="ingress === 'native' && mapping.kind === mappingTargetProtocol"
          v-model="mapping.proxy_protocol" :kind="mapping.kind"
          :original="originalNativeMapping" :disabled="busy" />
        <template v-if="ingress === 'native' && mapping.kind === 'udp' && mappingTargetProtocol === 'udp'">
          <a-form-item label="UDP 转发策略">
            <a-select aria-label="UDP 转发策略" v-model:value="udpMode" :options="[{ label: '按来源复用会话', value: 'session' }, { label: '按请求限制响应', value: 'request' }]" />
          </a-form-item>
          <div v-if="udpMode === 'request'" class="udp-budget">
            <a-form-item label="最多响应次数" html-for="mapping-udp-responses" extra="填 0 只转发请求" required>
              <a-input-number id="mapping-udp-responses" aria-label="最多响应次数" v-model:value="udpPolicy.responses" :min="0" :max="1024" :precision="0" />
            </a-form-item>
            <a-form-item label="响应超时（毫秒）" html-for="mapping-udp-timeout" extra="填 0 只转发请求" required>
              <a-input-number id="mapping-udp-timeout" aria-label="响应超时（毫秒）" v-model:value="udpPolicy.timeout_ms" :min="0" :max="60000" :precision="0" />
            </a-form-item>
          </div>
        </template>
      </a-form>
      <a-form v-else-if="dialog === 'device'" :model="newDevice" :disabled="busy" layout="vertical" @finish="submit">
        <a-form-item v-if="typeOptions.length > 1" label="客户端类型" html-for="new-client-type" required>
          <a-select id="new-client-type" aria-label="客户端类型" v-model:value="newDevice.client_type" :options="typeOptions" />
        </a-form-item>
        <a-form-item label="客户端名称" html-for="new-client-label" required>
          <a-input id="new-client-label" v-model:value="newDevice.label" :maxlength="120" />
        </a-form-item>
        <a-form-item label="客户端备注" html-for="new-client-note"><a-textarea id="new-client-note" v-model:value="newDevice.note" :maxlength="360" :rows="3" /></a-form-item>
        <a-form-item label="应用全局安全组" extra="关闭后客户端不应用普通全局安全组，强制全局安全组仍会生效。">
          <a-switch v-model:checked="newDevice.apply_global_security_group" checked-children="应用" un-checked-children="忽略" />
        </a-form-item>
        <ClientAccessFields v-if="newDevice.client_type === 'native'" v-model="newDevice.access" :disabled="busy" />
      </a-form>
      <a-form v-else-if="dialog === 'account'" :model="newAccount" layout="vertical" @finish="submit">
        <a-form-item label="账号" html-for="new-account-name" required><a-input id="new-account-name" v-model:value="newAccount.username" placeholder="3 至 40 位小写字母、数字、短横线或下划线" /></a-form-item>
        <a-form-item label="临时密码" html-for="new-account-password" extra="用户角色启用后，用户首次登录须修改临时密码。" required>
          <a-input-password id="new-account-password" v-model:value="newAccount.password" autocomplete="new-password" />
        </a-form-item>
      </a-form>
      <a-form v-else :model="change" layout="vertical" @finish="submit">
        <VerificationField id="change-current-password" v-model="change.current" :use-code="state.account?.two_factor_enabled"
          :busy="busy" password-label="当前密码" />
        <a-form-item label="新密码" html-for="change-new-password" required><a-input-password id="change-new-password" v-model:value="change.password" autocomplete="new-password" /></a-form-item>
      </a-form>
      <template #footer="{ requestClose }">
        <a-button :disabled="busy" @click="requestClose">取消</a-button>
        <a-button type="primary" :loading="busy" :disabled="dialog === 'mapping' && editingMapping && !dialogDirty"
          @click="submit">{{ dialog === 'device' ? '添加' : '保存' }}</a-button>
      </template>
    </BusinessDrawer>
  </a-config-provider>
</template>

<style scoped src="./layout/console-app.css"></style>
