<script setup lang="ts">
import { defineAsyncComponent, ref, watch } from 'vue'
import zhCN from 'ant-design-vue/es/locale/zh_CN'
import { delegatedRoleOptions } from './accounts/platform-roles'
import { useConsoleWorkspace } from './useConsoleWorkspace'
import BrandLogo from './brand/BrandLogo.vue'
import { useConsoleAppearance } from './brand/useConsoleAppearance'
import ConsoleIcon from './layout/ConsoleIcon.vue'
import ConsoleShell from './layout/ConsoleShell.vue'
import ClientList from './clients/ClientList.vue'
import ClientKeyDialog from './clients/ClientKeyDialog.vue'
import TunnelMetrics from './TunnelMetrics.vue'
import ProxyDiagnostics from './operations/ProxyDiagnostics.vue'
import VisitorOperations from './operations/VisitorOperations.vue'
import MappingApplyStatus from './operations/MappingApplyStatus.vue'
import MappingTable from './operations/MappingTable.vue'
import MappingRelayField from './operations/MappingRelayField.vue'
import MappingCompressionField from './operations/MappingCompressionField.vue'
import { mappingCompressionText, mappingRelayText } from './operations/mapping-fields'
import NativePortField from './ingress/NativePortField.vue'
import NativeProxyProtocolField from './ingress/NativeProxyProtocolField.vue'

const MappingBandwidth = defineAsyncComponent(() => import('./operations/MappingBandwidth.vue'))
const MappingQuota = defineAsyncComponent(() => import('./operations/MappingQuota.vue'))
const MappingDisableDialog = defineAsyncComponent(() => import('./operations/MappingDisableDialog.vue'))
const MappingVersionDialog = defineAsyncComponent(() => import('./operations/MappingVersionDialog.vue'))
const DeviceBandwidth = defineAsyncComponent(() => import('./operations/DeviceBandwidth.vue'))
const NativeRouteBackends = defineAsyncComponent(() => import('./operations/NativeRouteBackends.vue'))
const PortResources = defineAsyncComponent(() => import('./ingress/PortResources.vue'))
const SecurityGroups = defineAsyncComponent(() => import('./ingress/SecurityGroups.vue'))
const ProtocolCatalog = defineAsyncComponent(() => import('./operations/ProtocolCatalog.vue'))
const PublicIngress = defineAsyncComponent(() => import('./ingress/PublicIngress.vue'))
const TrafficHistory = defineAsyncComponent(() => import('./history/TrafficHistory.vue'))
const AuditHistory = defineAsyncComponent(() => import('./history/AuditHistory.vue'))
const ConfigurationHistory = defineAsyncComponent(() => import('./history/configuration/ConfigurationHistory.vue'))
const JobOperations = defineAsyncComponent(() => import('./history/JobOperations.vue'))
const RotationCenter = defineAsyncComponent(() => import('./rotation/RotationCenter.vue'))
const NotificationCenter = defineAsyncComponent(() => import('./notifications/NotificationCenter.vue'))
const MappingPlan = defineAsyncComponent(() => import('./operations/MappingPlan.vue'))
const ProjectWorkspace = defineAsyncComponent(() => import('./projects/ProjectWorkspace.vue'))
const SshGatewayAccess = defineAsyncComponent(() => import('./operations/SshGatewayAccess.vue'))
const AccountAdministration = defineAsyncComponent(() => import('./accounts/AccountAdministration.vue'))
const RolePermissions = defineAsyncComponent(() => import('./accounts/RolePermissions.vue'))
const LoginSecurity = defineAsyncComponent(() => import('./accounts/security/LoginSecurity.vue'))
const DeviceAccessControl = defineAsyncComponent(() => import('./accounts/DeviceAccessControl.vue'))
const DeviceRuntimeExtensions = defineAsyncComponent(() => import('./operations/extensions/DeviceRuntimeExtensions.vue'))
const DeviceRuntimeDetails = defineAsyncComponent(() => import('./operations/extensions/DeviceRuntimeDetails.vue'))
const DeviceLogs = defineAsyncComponent(() => import('./history/device-logs/DeviceLogs.vue'))
const OperationsMonitor = defineAsyncComponent(() => import('./monitoring/OperationsMonitor.vue'))
const AlertEventRecords = defineAsyncComponent(() => import('./monitoring/AlertEventRecords.vue'))
const SystemLogRecords = defineAsyncComponent(() => import('./monitoring/SystemLogRecords.vue'))
const AlertRuleSettings = defineAsyncComponent(() => import('./monitoring/AlertRuleSettings.vue'))
const rulesOpen = ref(false)
const eventsVersion = ref(0)
const ActivityOverview = defineAsyncComponent(() => import('./overview/ActivityOverview.vue'))

const {
  state, panel, visiblePanels, rotationDevice, dialog, canSubmitDialog, error, busy, loginForm, newAccount,
  loginCaptcha, captchaAnswer, captchaRequired, captchaLoading, captchaError, refreshLoginCaptcha,
  newDevice, createdClient, change, isAdmin, canMaintain, titles, mapping, mappingProvider,
  ingress, udpMode, udpPolicy, mappingDetail, deviceBandwidth, deviceAccess, deviceExtensions, deviceLog, deviceRuntime, detailMetrics, native,
  ingressOptions, portHint, publicPort, editingMapping, originalNativeMapping,
  currentNativePort, isPrivate, kindOptions, selectIngress,
  options, label, refresh, selectPanel, selectProject, configurationFilters, showConfigurationHistory, perform, login, logout, submit,
  openMapping, retryMapping, toggle, openRotation,
  mappingVersionsPath, versionMapping, disablingMappingPath, disablingMapping,
} = useConsoleWorkspace()
watch(panel, () => { rulesOpen.value = false })
const { antTheme: consoleTheme, isDark, toggleTheme } = useConsoleAppearance()
</script>

<template>
  <a-config-provider :locale="zhCN" :theme="consoleTheme">
    <main v-if="state.phase !== 'ready'" class="entry">
      <section class="login" aria-labelledby="console-login-title">
        <div class="login-brand">
          <BrandLogo />
          <button type="button" class="login-theme" :aria-label="isDark ? '切换浅色模式' : '切换深色模式'" @click="toggleTheme">
            <ConsoleIcon :name="isDark ? 'sun' : 'moon'" />
          </button>
        </div>
        <h1 id="console-login-title">穿透控制台</h1>
        <a-alert v-if="error" :message="error" type="error" show-icon />
        <a-form v-if="state.phase === 'login'" name="login" :model="loginForm" layout="vertical" @finish="login">
          <a-form-item label="账号" name="username">
            <a-input v-model:value="loginForm.username" autocomplete="username" :disabled="busy" />
          </a-form-item>
          <a-form-item label="密码" name="password">
            <a-input-password v-model:value="loginForm.password" autocomplete="current-password" autofocus />
          </a-form-item>
          <a-form-item v-if="captchaRequired || loginCaptcha" label="图形验证码" html-for="login-captcha-code">
            <div class="captcha-controls" :aria-busy="captchaLoading">
              <a-input id="login-captcha-code" v-model:value="captchaAnswer" inputmode="numeric" autocomplete="off" :maxlength="6"
                :disabled="busy || captchaLoading || !loginCaptcha" />
              <a-button html-type="button" :loading="captchaLoading" :disabled="busy" @click="refreshLoginCaptcha">换一张</a-button>
              <img v-if="loginCaptcha" :src="loginCaptcha.image" alt="本次登录的图形验证码" class="captcha-image" />
              <span v-else-if="captchaLoading" class="captcha-status" role="status">正在加载验证码</span>
              <span v-if="captchaError" class="captcha-status" role="alert">{{ captchaError }}</span>
            </div>
          </a-form-item>
          <a-button type="primary" html-type="submit" block :loading="busy"
            :disabled="!loginForm.username || !loginForm.password || captchaLoading
              || (captchaRequired && (!loginCaptcha || !/^\d{6}$/.test(captchaAnswer.trim())))">登录控制台</a-button>
        </a-form>
        <a-form v-else-if="state.phase === 'change'" name="first-password" :model="change" layout="vertical" @finish="submit">
          <a-alert message="首次登录需要修改密码" type="info" show-icon />
          <a-form-item label="当前密码" name="current"><a-input-password v-model:value="change.current" autocomplete="current-password" /></a-form-item>
          <a-form-item label="新密码" name="password"><a-input-password v-model:value="change.password" autocomplete="new-password" /></a-form-item>
          <a-button type="primary" html-type="submit" block :loading="busy" :disabled="!change.current || !change.password">更新密码</a-button>
          <a-button type="link" block @click="logout">返回登录</a-button>
        </a-form>
        <a-spin v-else-if="state.phase === 'loading'" />
        <a-button v-else @click="perform(refresh)">重新连接</a-button>
      </section>
    </main>
    <ConsoleShell v-else :panel="panel" :title="panel ? titles[panel] : undefined" :username="state.account?.username" :visible-panels="visiblePanels"
      @select="key => selectPanel({ key })" @password="dialog = 'password'" @logout="logout">
      <template #project>
        <ProjectWorkspace :current="state.project" :projects="state.projects"
          @select="selectProject" @changed="refresh(true)" />
      </template>
        <div :key="state.project ?? 'personal'" class="content">
          <div v-if="panel === 'mappings' && state.can('mappings.create')
              || panel === 'clients' && state.can('clients.create')
              || panel === 'accounts' && state.can('accounts.manage')" class="page-title console-page-actions">
            <a-button type="primary"
              @click="panel === 'mappings' ? openMapping() : dialog = panel === 'clients' ? 'device' : 'account'">
              <template #icon><span aria-hidden="true" class="create-symbol">+</span></template>
              {{ panel === 'mappings' ? '新建映射' : panel === 'clients' ? '添加客户端' : '新建账号' }}
            </a-button>
          </div>
          <a-alert v-if="error" :message="error" type="error" show-icon closable @close="error = ''" />
          <a-spin v-if="!state.permissionsReady" />
          <a-alert v-else-if="!panel" type="info" show-icon message="当前空间暂无可访问的功能" />
          <TunnelMetrics v-if="panel === 'mappings' || panel === 'diagnostics'" :status="state.status" />
          <ActivityOverview v-if="panel === 'overview'" :status="state.status" :mappings="state.mappings" :devices="state.devices"
            :observed-at="state.statusObservedAt" :request-ms="state.statusRequestMs" :refreshing="busy"
            @refresh="perform(() => refresh(true))" @navigate="key => selectPanel({ key })" @mapping="mappingDetail = $event"
            @failures="showConfigurationHistory({ phase: 'failed' })" />
          <OperationsMonitor v-else-if="panel === 'monitoring'">
            <template #actions>
              <a-button v-if="isAdmin && state.can('page.notifications') && state.can('notifications.manage')" @click="rulesOpen = true">
                <ConsoleIcon name="bell" /> 告警规则
              </a-button>
            </template>
            <AlertEventRecords :revision="eventsVersion" />
            <SystemLogRecords v-if="state.can('monitoring.logs')" :can-manage="state.can('monitoring.manageLogs')" />
            <AlertRuleSettings v-if="rulesOpen && isAdmin && state.can('page.notifications') && state.can('notifications.manage')"
              :devices="state.devices" :mappings="state.mappings" :is-admin="isAdmin"
              @close="rulesOpen = false" @changed="eventsVersion++" />
          </OperationsMonitor>
          <MappingTable v-else-if="panel === 'mappings'" :mappings="state.mappings"
            :busy="busy" :observed-at="state.statusObservedAt" :public-port="publicPort" :device-label="label"
            @detail="mappingDetail = $event" @edit="openMapping" @toggle="toggle" @updated="refresh(true)">
            <template #tools="{ matching }">
              <MappingPlan v-if="state.can('mappings.batch')" :mappings="matching" @applied="refresh(true)" />
            </template>
          </MappingTable>
          <ClientList v-else-if="panel === 'clients'" :devices="state.devices" :busy="busy"
            @runtime="deviceRuntime = $event" @bandwidth="deviceBandwidth = $event" @rotation="openRotation"
            @access="deviceAccess = $event" @extensions="deviceExtensions = $event" @logs="deviceLog = $event"
            @changed="perform(() => refresh(true))" />
          <VisitorOperations v-else-if="panel === 'visitors'" :can-configure="state.can('visitors.manage')" :devices="state.devices" :mappings="state.mappings"
            @history="showConfigurationHistory" />
          <ProxyDiagnostics v-else-if="panel === 'diagnostics'" :devices="state.devices" :can-configure="state.can('diagnostics.run')" />
          <PortResources v-else-if="panel === 'ports'" :accounts="state.accounts" :native-enabled="Boolean(native)" />
          <SecurityGroups v-else-if="panel === 'security'" :can-configure="state.can('security.manage')" :mappings="state.mappings" />
          <ProtocolCatalog v-else-if="panel === 'protocols'" :can-maintain="state.can('protocols.manage')" />
          <PublicIngress v-else-if="panel === 'public' && state.account" :account="state.account"
            :accounts="state.accounts" :devices="state.devices" :can-configure="state.can('public.manage')" @history="showConfigurationHistory" />
          <TrafficHistory v-else-if="panel === 'traffic' && state.account" :account="state.account" :accounts="state.accounts" :devices="state.devices" />
          <AuditHistory v-else-if="panel === 'audit'" />
          <ConfigurationHistory v-else-if="panel === 'configurationHistory'" :initial-filters="configurationFilters" />
          <JobOperations v-else-if="panel === 'jobs'" />
          <NotificationCenter v-else-if="panel === 'notifications'" :is-admin="isAdmin"
            :devices="state.devices" :mappings="state.mappings" />
          <RotationCenter v-else-if="panel === 'rotation'" :key="rotationDevice ?? 'rotation'" :devices="state.devices"
            :initial-device="rotationDevice" :can-configure="state.can('rotation.manage')" :can-view-gateway="canMaintain" />
          <div v-else-if="panel === 'accounts'" class="account-settings">
            <section class="table-panel" aria-label="账号与 SSH 网关访问">
              <AccountAdministration :accounts="state.accounts" @changed="refresh(true)" />
              <SshGatewayAccess :accounts="state.accounts" />
            </section>
            <RolePermissions />
          </div>
          <LoginSecurity v-else-if="panel === 'securityManagement'" />
        </div>
    </ConsoleShell>
    <DeviceBandwidth v-if="deviceBandwidth" :key="deviceBandwidth.id" :device="deviceBandwidth"
      :can-configure="state.can('clients.configure')" @close="deviceBandwidth = undefined" />
    <DeviceAccessControl v-if="deviceAccess" :key="deviceAccess.id" :device="deviceAccess"
      @close="deviceAccess = undefined" @changed="refresh(true)" />
    <DeviceRuntimeExtensions v-if="deviceExtensions" :key="deviceExtensions.id" :device="deviceExtensions"
      :can-configure="state.can('clients.configure')" @close="deviceExtensions = undefined" @history="showConfigurationHistory" />
    <DeviceLogs v-if="deviceLog && state.can('clients.logs')" :key="deviceLog.id" :device="deviceLog" @close="deviceLog = undefined" />
    <DeviceRuntimeDetails v-if="deviceRuntime" :key="deviceRuntime.id" :device="deviceRuntime" :can-read-logs="state.can('clients.logs')"
      @close="deviceRuntime = undefined" @logs="deviceLog = deviceRuntime; deviceRuntime = undefined" />
    <MappingDisableDialog v-if="disablingMapping && state.can('mappings.edit')" :key="disablingMapping.path" :mapping="disablingMapping"
      @close="disablingMappingPath = undefined" @changed="perform(() => refresh(true))" />
    <MappingVersionDialog v-if="versionMapping" :key="versionMapping.path" :mapping="versionMapping" :can-configure="state.can('mappings.rollback')"
      @close="mappingVersionsPath = undefined" @changed="perform(() => refresh(true))" />
    <a-modal :open="mappingDetail !== undefined && !versionMapping && !disablingMapping" :title="mappingDetail?.label ?? '映射详情'" :footer="null" @cancel="mappingDetail = undefined">
      <a-descriptions v-if="mappingDetail" :column="1" size="small" bordered>
        <a-descriptions-item label="外部入口">{{ mappingDetail.port == null ? mappingDetail.path : publicPort(mappingDetail.port) }}</a-descriptions-item>
        <a-descriptions-item label="内网目标">{{ mappingDetail.target }}</a-descriptions-item>
        <a-descriptions-item label="工作中继">{{ mappingRelayText(mappingDetail) }}</a-descriptions-item>
        <a-descriptions-item label="中继压缩">{{ mappingCompressionText(mappingDetail) }}</a-descriptions-item>
        <a-descriptions-item label="配置生效">
          <MappingApplyStatus :config="mappingDetail" detail />
          <a-button v-if="state.can('page.configurationHistory')" type="link" @click="showConfigurationHistory({ kind: 'mapping', resource: mappingDetail.path })">配置履历</a-button>
          <a-button type="link" @click="mappingVersionsPath = mappingDetail.path">历史版本</a-button>
          <a-button v-if="state.can('mappings.edit') && mappingDetail.config_state === 'failed' && mappingDetail.desired_mapping" type="link"
            :disabled="busy" @click="openMapping(mappingDetail)">编辑并重试</a-button>
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.drain_until && mappingDetail.drain_until * 1000 > (state.statusObservedAt ?? Date.now())" label="排空截止">
          {{ new Date(mappingDetail.drain_until * 1000).toLocaleString('zh-CN') }}
          <a-button v-if="state.can('mappings.edit') && !mappingDetail.enabled" type="link" danger
            @click="disablingMappingPath = mappingDetail.path">立即结束排空</a-button>
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.port != null && (mappingDetail.kind === 'tcp' || mappingDetail.kind === 'udp')" label="PROXY protocol">
          {{ mappingDetail.proxy_protocol ?? '关闭' }}
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.port != null && (mappingDetail.kind === 'tcp' || mappingDetail.kind === 'udp')" label="负载组与健康检查">
          <NativeRouteBackends :key="mappingDetail.path" :mapping="mappingDetail" :devices="state.devices" :can-configure="state.can('mappings.configure')" />
          <a-button v-if="state.can('page.configurationHistory')" type="link" @click="showConfigurationHistory({ kind: 'native_group', resource: mappingDetail.path })">负载组履历</a-button>
        </a-descriptions-item>
        <a-descriptions-item label="流量限速">
          <MappingBandwidth :key="mappingDetail.path" :mapping="mappingDetail" :can-configure="state.can('mappings.configure')" />
        </a-descriptions-item>
        <a-descriptions-item label="流量配额">
          <MappingQuota :key="mappingDetail.path" :mapping="mappingDetail" :can-configure="state.can('mappings.configure')" />
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.udp_policy" label="UDP 回包预算">
          <template v-if="!mappingDetail.udp_policy.responses || !mappingDetail.udp_policy.timeout_ms">只转发请求</template>
          <template v-else>{{ mappingDetail.udp_policy.responses }} 个响应 / {{ mappingDetail.udp_policy.timeout_ms }} 毫秒</template>
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.enabled && mappingDetail.listening === false" label="状态">
          {{ native ? '端口尚未绑定' : '服务端未开启原生入口' }}
          <a-button v-if="native && state.can('mappings.edit')" type="link" :disabled="busy" @click="retryMapping(mappingDetail)">重试监听</a-button>
        </a-descriptions-item>
        <a-descriptions-item label="活跃会话">{{ detailMetrics?.active ?? 0 }}</a-descriptions-item>
        <a-descriptions-item label="累计建连 / 失败">{{ detailMetrics?.established ?? '0' }} / {{ detailMetrics?.failed ?? '0' }}</a-descriptions-item>
        <a-descriptions-item label="上行 / 下行字节">{{ detailMetrics?.upload ?? '0' }} / {{ detailMetrics?.download ?? '0' }}</a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.kind === 'udp' || mappingDetail.kind === 'sudp'" label="上行 / 下行数据报">{{ detailMetrics?.datagrams_up ?? '0' }} / {{ detailMetrics?.datagrams_down ?? '0' }}</a-descriptions-item>
      </a-descriptions>
    </a-modal>
    <ClientKeyDialog v-if="createdClient && state.can('clients.key')" :client="createdClient" @close="createdClient = undefined" />
    <a-modal :open="dialog !== null && canSubmitDialog" :title="dialog === 'mapping' ? (editingMapping ? '编辑穿透映射' : '新建穿透映射') : dialog === 'device' ? '添加客户端' : dialog === 'account' ? '新建账号' : '修改密码'" :confirm-loading="busy" ok-text="保存" @cancel="dialog = null" @ok="submit">
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <a-form v-if="dialog === 'mapping'" :model="mapping" layout="vertical" @finish="submit">
        <a-form-item label="名称" name="label" html-for="mapping-label"><a-input id="mapping-label" v-model:value="mapping.label" maxlength="60" /></a-form-item>
        <a-form-item label="外部入口">
          <a-select aria-label="外部入口" v-model:value="ingress" :options="ingressOptions" :disabled="editingMapping" @change="selectIngress" />
        </a-form-item>
        <a-form-item :label="ingress === 'wss' ? 'WSS 路径' : '映射标识'" name="path" html-for="mapping-path">
          <a-input id="mapping-path" v-model:value="mapping.path" placeholder="/ssh" :readonly="editingMapping" />
        </a-form-item>
        <a-form-item label="业务类型" html-for="mapping-kind" :extra="isPrivate(mapping.kind) ? '私有访问仅对已授权的访问客户端开放。' : undefined">
          <a-select id="mapping-kind" aria-label="业务类型" v-model:value="mapping.kind" :options="kindOptions" />
        </a-form-item>
        <a-form-item label="提供端" html-for="mapping-provider"><a-select id="mapping-provider" aria-label="提供端" v-model:value="mapping.provider" :options="options('provider')" /></a-form-item>
        <MappingRelayField v-model="mapping.relay_protocol" :providers="[mappingProvider]" :disabled="busy" />
        <MappingCompressionField v-model="mapping.relay_compression" :providers="[mappingProvider]" :disabled="busy" />
        <a-form-item v-if="ingress === 'wss'" label="访问端" html-for="mapping-visitor"><a-select id="mapping-visitor" aria-label="访问端" v-model:value="mapping.visitor" :options="options('visitor')" /></a-form-item>
        <NativePortField v-else v-model="mapping.port" :provider="mapping.provider" :kind="mapping.kind"
          :current-port="currentNativePort" :hint="portHint" />
        <NativeProxyProtocolField v-if="ingress === 'native'" v-model="mapping.proxy_protocol" :kind="mapping.kind"
          :original="originalNativeMapping" :disabled="busy" />
        <template v-if="ingress === 'native' && mapping.kind === 'udp'">
          <a-form-item label="UDP 转发策略">
            <a-select aria-label="UDP 转发策略" v-model:value="udpMode" :options="[{ label: '按来源复用会话', value: 'session' }, { label: '按请求限制响应', value: 'request' }]" />
          </a-form-item>
          <div v-if="udpMode === 'request'" class="udp-budget">
            <a-form-item label="最多响应次数" extra="填 0 只转发请求">
              <a-input-number aria-label="最多响应次数" v-model:value="udpPolicy.responses" :min="0" :max="1024" :precision="0" />
            </a-form-item>
            <a-form-item label="响应超时（毫秒）" extra="填 0 只转发请求">
              <a-input-number aria-label="响应超时（毫秒）" v-model:value="udpPolicy.timeout_ms" :min="0" :max="60000" :precision="0" />
            </a-form-item>
          </div>
        </template>
        <a-form-item label="内网目标" name="target" html-for="mapping-target"><a-input id="mapping-target" v-model:value="mapping.target" placeholder="127.0.0.1:22" /></a-form-item>
      </a-form>
      <a-form v-else-if="dialog === 'device'" :model="newDevice" layout="vertical" @finish="submit">
        <a-form-item label="客户端名称"><a-input v-model:value="newDevice.label" maxlength="60" /></a-form-item>
        <a-form-item label="角色"><a-select v-model:value="newDevice.role" :options="[{ label: '提供端', value: 'provider' }, { label: '访问端', value: 'visitor' }]" /></a-form-item>
      </a-form>
      <a-form v-else-if="dialog === 'account'" :model="newAccount" layout="vertical" @finish="submit">
        <a-form-item label="账号"><a-input v-model:value="newAccount.username" placeholder="3 至 40 位小写字母、数字、短横线或下划线" /></a-form-item>
        <a-form-item label="角色"><a-select v-model:value="newAccount.role" :options="delegatedRoleOptions" /></a-form-item>
        <a-form-item label="临时密码"><a-input-password v-model:value="newAccount.password" autocomplete="new-password" /></a-form-item>
      </a-form>
      <a-form v-else :model="change" layout="vertical" @finish="submit">
        <a-form-item label="当前密码"><a-input-password v-model:value="change.current" autocomplete="current-password" /></a-form-item>
        <a-form-item label="新密码"><a-input-password v-model:value="change.password" autocomplete="new-password" /></a-form-item>
      </a-form>
    </a-modal>
  </a-config-provider>
</template>

<style scoped>
.account-settings { display: grid; gap: 14px; }
.login-brand { display: flex; align-items: center; justify-content: space-between; gap: 14px; }
.login-theme {
  display: grid;
  place-items: center;
  flex: 0 0 40px;
  block-size: 40px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  color: var(--console-muted);
  background: var(--console-surface-muted);
  cursor: pointer;
}
.login-theme:hover { color: var(--console-link); }
.login-theme:focus-visible { outline: 2px solid var(--console-link); outline-offset: 2px; }
.login-theme svg { width: 18px; height: 18px; }
.console-page-actions { justify-content: flex-end; }
.create-symbol { margin-inline-end: 5px; font-size: 17px; font-weight: 400; line-height: 1; }
.captcha-controls {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 8px;
}
.captcha-image, .captcha-status { grid-column: 1 / -1; }
.captcha-image { grid-row: 1; max-width: 100%; max-height: 64px; border-radius: 6px; }
.captcha-status { overflow-wrap: anywhere; }
</style>
