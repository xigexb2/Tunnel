<script setup lang="ts">
import { defineAsyncComponent } from 'vue'
import zhCN from 'ant-design-vue/es/locale/zh_CN'
import { delegatedRoleOptions } from './accounts/platform-roles'
import { useConsoleWorkspace } from './useConsoleWorkspace'
import BrandLogo from './brand/BrandLogo.vue'
import { useConsoleTheme } from './brand/useConsoleTheme'
import TunnelMetrics from './TunnelMetrics.vue'
import ProxyDiagnostics from './operations/ProxyDiagnostics.vue'
import VisitorOperations from './operations/VisitorOperations.vue'
import MappingApplyStatus from './operations/MappingApplyStatus.vue'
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
const DeviceAccessControl = defineAsyncComponent(() => import('./accounts/DeviceAccessControl.vue'))
const DeviceRuntimeExtensions = defineAsyncComponent(() => import('./operations/extensions/DeviceRuntimeExtensions.vue'))
const DeviceRuntimeDetails = defineAsyncComponent(() => import('./operations/extensions/DeviceRuntimeDetails.vue'))
const DeviceLogs = defineAsyncComponent(() => import('./history/device-logs/DeviceLogs.vue'))
const ActivityOverview = defineAsyncComponent(() => import('./overview/ActivityOverview.vue'))

const {
  state, panel, rotationDevice, dialog, error, busy, loginForm, newAccount, filter,
  credentials, invite, change, canConfigure, isAdmin, canMaintain, titles, mapping, mappingProvider,
  ingress, udpMode, udpPolicy, mappingDetail, deviceBandwidth, deviceAccess, deviceExtensions, deviceLog, deviceRuntime, detailMetrics, native,
  ingressOptions, portHint, publicPort, editingMapping, originalNativeMapping,
  currentNativePort, isPrivate, kindOptions, selectIngress, visibleMappings,
  options, label, refresh, selectPanel, selectProject, configurationFilters, showConfigurationHistory, perform, login, logout, submit,
  openMapping, removeMapping, retryMapping, toggle, openRotation,
  mappingVersionsPath, versionMapping, disablingMappingPath, disablingMapping,
} = useConsoleWorkspace()
const consoleTheme = useConsoleTheme()
</script>

<template>
  <a-config-provider :locale="zhCN" :theme="consoleTheme">
    <main v-if="state.phase !== 'ready'" class="entry">
      <section class="login">
        <BrandLogo />
        <h1>穿透控制台</h1>
        <a-alert v-if="error" :message="error" type="error" show-icon />
        <a-form v-if="state.phase === 'login'" name="login" :model="loginForm" layout="vertical" @finish="login">
          <a-form-item label="账号" name="username">
            <a-input v-model:value="loginForm.username" autocomplete="username" />
          </a-form-item>
          <a-form-item label="密码" name="password">
            <a-input-password v-model:value="loginForm.password" autocomplete="current-password" autofocus />
          </a-form-item>
          <a-button type="primary" html-type="submit" block :loading="busy" :disabled="!loginForm.username || !loginForm.password">登录控制台</a-button>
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
    <div v-else class="shell">
      <aside>
        <div class="sidebar-brand"><BrandLogo /></div>
        <a-menu :selected-keys="[panel]" mode="inline" @select="selectPanel">
          <a-menu-item key="overview">运行概览</a-menu-item>
          <a-menu-item key="mappings">穿透映射</a-menu-item>
          <a-menu-item key="public">公网域名与路由</a-menu-item>
          <a-menu-item key="visitors">访问者</a-menu-item>
          <a-menu-item key="devices">设备与证书</a-menu-item>
          <a-menu-item key="rotation">证书轮换</a-menu-item>
          <a-menu-item v-if="isAdmin" key="ports">端口资源</a-menu-item>
          <a-menu-item key="security">安全组</a-menu-item>
          <a-menu-item key="protocols">协议目录</a-menu-item>
          <a-menu-item key="diagnostics">代理诊断</a-menu-item>
          <a-menu-item key="traffic">历史流量</a-menu-item>
          <a-menu-item key="audit">审计记录</a-menu-item>
          <a-menu-item key="configurationHistory">配置履历</a-menu-item>
          <a-menu-item v-if="canMaintain" key="jobs">任务调度</a-menu-item>
          <a-menu-item key="notifications">告警与通知</a-menu-item>
          <a-menu-item v-if="isAdmin" key="accounts">账号与权限</a-menu-item>
        </a-menu>
      </aside>
      <main class="workspace">
        <header class="topbar">
          <span>{{ state.account?.username }}</span>
          <a-space>
            <ProjectWorkspace :current="state.project" :projects="state.projects" :account="state.account"
              @select="selectProject" @changed="refresh(true)" />
            <a-button type="text" @click="dialog = 'password'">修改密码</a-button>
            <a-button type="text" @click="logout">退出</a-button>
          </a-space>
        </header>
        <div :key="state.project ?? 'personal'" class="content">
          <div class="page-title">
            <h1>{{ titles[panel as keyof typeof titles] }}</h1>
            <a-button v-if="canConfigure && ['mappings', 'devices', 'accounts'].includes(panel)" type="primary" @click="panel === 'mappings' ? openMapping() : dialog = panel === 'devices' ? 'device' : 'account'">
              {{ panel === 'mappings' ? '新建映射' : panel === 'devices' ? '注册设备' : '新建账号' }}
            </a-button>
          </div>
          <a-alert v-if="error" :message="error" type="error" show-icon closable @close="error = ''" />
          <TunnelMetrics v-if="panel === 'mappings' || panel === 'diagnostics'" :status="state.status" />
          <ActivityOverview v-if="panel === 'overview'" :status="state.status" :mappings="state.mappings" :devices="state.devices"
            :observed-at="state.statusObservedAt" :request-ms="state.statusRequestMs" :refreshing="busy"
            @refresh="perform(() => refresh(true))" @navigate="key => selectPanel({ key })" @mapping="mappingDetail = $event"
            @failures="showConfigurationHistory({ phase: 'failed' })" />
          <section v-else-if="panel === 'mappings'" class="table-panel">
            <div class="tools">
              <a-input-search v-model:value="filter" aria-label="筛选映射" placeholder="搜索名称、路径、端口或目标" allow-clear />
              <MappingPlan v-if="canConfigure" :mappings="visibleMappings" @applied="refresh(true)" />
            </div>
            <vxe-table :data="visibleMappings" stripe :row-config="{ keyField: 'path' }" empty-text="暂无匹配的映射">
              <vxe-column field="label" title="名称" min-width="130" />
              <vxe-column title="入口" min-width="170">
                <template #default="{ row }">
                  <a-tag>{{ row.port == null ? 'WSS' : '原生' }}</a-tag>
                  <code>{{ row.port == null ? row.path : publicPort(row.port) }}</code>
                </template>
              </vxe-column>
              <vxe-column field="kind" title="类型" width="82"><template #default="{ row }">{{ row.kind.toUpperCase() }}</template></vxe-column>
              <vxe-column field="target" title="内网目标" min-width="150" />
              <vxe-column title="设备" min-width="150">
                <template #default="{ row }">{{ label(row.provider) }}{{ row.visitor ? ' / ' + label(row.visitor) : '' }}</template>
              </vxe-column>
              <vxe-column title="工作中继" min-width="165">
                <template #default="{ row }">{{ mappingRelayText(row) }}</template>
              </vxe-column>
              <vxe-column title="状态" width="105">
                <template #default="{ row }">
                  <a-tag v-if="!row.enabled && ['pending', 'committed'].includes(row.config_state)" color="orange">待启用</a-tag>
                  <a-tag v-else-if="!row.enabled && row.drain_until * 1000 > (state.statusObservedAt ?? Date.now())" color="orange">排空中</a-tag>
                  <a-tag v-else-if="!row.enabled">已停用</a-tag>
                  <a-tag v-else-if="row.listening === false" color="orange">监听失败</a-tag>
                  <a-tag v-else color="green">{{ row.port == null ? '已启用' : '监听中' }}</a-tag>
                </template>
              </vxe-column>
              <vxe-column title="配置生效" width="145">
                <template #default="{ row }"><MappingApplyStatus :config="row" /></template>
              </vxe-column>
              <vxe-column title="操作" min-width="225">
                <template #default="{ row }">
                  <a-button type="link" @click="mappingDetail = row">详情</a-button>
                  <a-button v-if="canConfigure" type="link" :disabled="busy || ['pending', 'committed'].includes(row.config_state)" @click="openMapping(row)">编辑</a-button>
                  <a-button v-if="canConfigure" type="link" :disabled="busy" @click="toggle(row)">{{ (row.enabled || (row.desired_mapping?.enabled && ['pending', 'committed'].includes(row.config_state))) ? '停用' : '启用' }}</a-button>
                  <a-button v-if="canConfigure" type="link" danger :disabled="busy" @click="removeMapping(row)">删除</a-button>
                </template>
              </vxe-column>
            </vxe-table>
          </section>
          <section v-else-if="panel === 'devices'" class="table-panel">
            <vxe-table :data="state.devices" stripe :row-config="{ keyField: 'id' }" empty-text="注册第一个设备后即可创建映射">
              <vxe-column field="label" title="设备名称" min-width="140" />
              <vxe-column field="id" title="设备 ID" min-width="220" show-overflow />
              <vxe-column title="角色" width="100"><template #default="{ row }">{{ row.role === 'provider' ? '提供端' : '访问端' }}</template></vxe-column>
              <vxe-column title="连接" width="94"><template #default="{ row }">
                <a-button type="link" :aria-label="`查看 ${row.label} 运行状态`" @click="deviceRuntime = row">
                  <a-tag :color="row.online ? 'green' : undefined">{{ row.online ? '在线' : '离线' }}</a-tag>
                </a-button>
              </template></vxe-column>
              <vxe-column title="流量限速" width="120"><template #default="{ row }">
                <a-button v-if="row.role === 'provider'" type="link" @click="deviceBandwidth = row">默认限速</a-button>
                <span v-else>—</span>
              </template></vxe-column>
              <vxe-column title="证书" width="140"><template #default="{ row }"><a-button type="link" @click="openRotation(row)">轮换与记录</a-button></template></vxe-column>
              <vxe-column title="接入" width="115"><template #default="{ row }"><a-button type="link" @click="deviceAccess = row">接入管理</a-button></template></vxe-column>
              <vxe-column title="扩展" width="120"><template #default="{ row }"><a-button type="link" @click="deviceExtensions = row">插件与虚拟网络</a-button></template></vxe-column>
              <vxe-column title="日志" width="96"><template #default="{ row }"><a-button type="link" @click="deviceLog = row">设备日志</a-button></template></vxe-column>
            </vxe-table>
          </section>
          <VisitorOperations v-else-if="panel === 'visitors'" :can-configure="canConfigure" :devices="state.devices" :mappings="state.mappings"
            @history="showConfigurationHistory" />
          <ProxyDiagnostics v-else-if="panel === 'diagnostics'" :devices="state.devices" :can-configure="canConfigure" />
          <PortResources v-else-if="panel === 'ports' && isAdmin" :accounts="state.accounts" :native-enabled="Boolean(native)" />
          <SecurityGroups v-else-if="panel === 'security'" :can-configure="canConfigure" :mappings="state.mappings" />
          <ProtocolCatalog v-else-if="panel === 'protocols'" :can-maintain="canMaintain" />
          <PublicIngress v-else-if="panel === 'public' && state.account" :account="state.account"
            :accounts="state.accounts" :devices="state.devices" :can-configure="canConfigure" @history="showConfigurationHistory" />
          <TrafficHistory v-else-if="panel === 'traffic' && state.account" :account="state.account" :accounts="state.accounts" :devices="state.devices" />
          <AuditHistory v-else-if="panel === 'audit'" />
          <ConfigurationHistory v-else-if="panel === 'configurationHistory'" :initial-filters="configurationFilters" />
          <JobOperations v-else-if="panel === 'jobs' && canMaintain" />
          <NotificationCenter v-else-if="panel === 'notifications'" :can-configure="canConfigure" :is-admin="isAdmin"
            :devices="state.devices" :mappings="state.mappings" />
          <RotationCenter v-else-if="panel === 'rotation'" :key="rotationDevice ?? 'rotation'" :devices="state.devices"
            :initial-device="rotationDevice" :can-configure="canConfigure" :can-view-gateway="canMaintain" />
          <section v-else-if="panel === 'accounts' && isAdmin" class="table-panel">
            <AccountAdministration :accounts="state.accounts" @changed="refresh(true)" />
            <SshGatewayAccess :accounts="state.accounts" />
          </section>
        </div>
      </main>
    </div>
    <DeviceBandwidth v-if="deviceBandwidth" :key="deviceBandwidth.id" :device="deviceBandwidth"
      :can-configure="canConfigure" @close="deviceBandwidth = undefined" />
    <DeviceAccessControl v-if="deviceAccess" :key="deviceAccess.id" :device="deviceAccess"
      :can-configure="canConfigure" @close="deviceAccess = undefined" @changed="refresh(true)" />
    <DeviceRuntimeExtensions v-if="deviceExtensions" :key="deviceExtensions.id" :device="deviceExtensions"
      :can-configure="canConfigure" @close="deviceExtensions = undefined" @history="showConfigurationHistory" />
    <DeviceLogs v-if="deviceLog" :key="deviceLog.id" :device="deviceLog" @close="deviceLog = undefined" />
    <DeviceRuntimeDetails v-if="deviceRuntime" :key="deviceRuntime.id" :device="deviceRuntime"
      @close="deviceRuntime = undefined" @logs="deviceLog = deviceRuntime; deviceRuntime = undefined" />
    <MappingDisableDialog v-if="disablingMapping && canConfigure" :key="disablingMapping.path" :mapping="disablingMapping"
      @close="disablingMappingPath = undefined" @changed="perform(() => refresh(true))" />
    <MappingVersionDialog v-if="versionMapping" :key="versionMapping.path" :mapping="versionMapping" :can-configure="canConfigure"
      @close="mappingVersionsPath = undefined" @changed="perform(() => refresh(true))" />
    <a-modal :open="mappingDetail !== undefined && !versionMapping && !disablingMapping" :title="mappingDetail?.label ?? '映射详情'" :footer="null" @cancel="mappingDetail = undefined">
      <a-descriptions v-if="mappingDetail" :column="1" size="small" bordered>
        <a-descriptions-item label="外部入口">{{ mappingDetail.port == null ? mappingDetail.path : publicPort(mappingDetail.port) }}</a-descriptions-item>
        <a-descriptions-item label="内网目标">{{ mappingDetail.target }}</a-descriptions-item>
        <a-descriptions-item label="工作中继">{{ mappingRelayText(mappingDetail) }}</a-descriptions-item>
        <a-descriptions-item label="中继压缩">{{ mappingCompressionText(mappingDetail) }}</a-descriptions-item>
        <a-descriptions-item label="配置生效">
          <MappingApplyStatus :config="mappingDetail" detail />
          <a-button type="link" @click="showConfigurationHistory({ kind: 'mapping', resource: mappingDetail.path })">配置履历</a-button>
          <a-button type="link" @click="mappingVersionsPath = mappingDetail.path">历史版本</a-button>
          <a-button v-if="canConfigure && mappingDetail.config_state === 'failed' && mappingDetail.desired_mapping" type="link"
            :disabled="busy" @click="openMapping(mappingDetail)">编辑并重试</a-button>
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.drain_until && mappingDetail.drain_until * 1000 > (state.statusObservedAt ?? Date.now())" label="排空截止">
          {{ new Date(mappingDetail.drain_until * 1000).toLocaleString('zh-CN') }}
          <a-button v-if="canConfigure && !mappingDetail.enabled" type="link" danger
            @click="disablingMappingPath = mappingDetail.path">立即结束排空</a-button>
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.port != null && (mappingDetail.kind === 'tcp' || mappingDetail.kind === 'udp')" label="PROXY protocol">
          {{ mappingDetail.proxy_protocol ?? '关闭' }}
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.port != null && (mappingDetail.kind === 'tcp' || mappingDetail.kind === 'udp')" label="负载组与健康检查">
          <NativeRouteBackends :key="mappingDetail.path" :mapping="mappingDetail" :devices="state.devices" :can-configure="canConfigure" />
          <a-button type="link" @click="showConfigurationHistory({ kind: 'native_group', resource: mappingDetail.path })">负载组履历</a-button>
        </a-descriptions-item>
        <a-descriptions-item label="流量限速">
          <MappingBandwidth :key="mappingDetail.path" :mapping="mappingDetail" :can-configure="canConfigure" />
        </a-descriptions-item>
        <a-descriptions-item label="流量配额">
          <MappingQuota :key="mappingDetail.path" :mapping="mappingDetail" :can-configure="canConfigure" />
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.udp_policy" label="UDP 回包预算">
          <template v-if="!mappingDetail.udp_policy.responses || !mappingDetail.udp_policy.timeout_ms">只转发请求</template>
          <template v-else>{{ mappingDetail.udp_policy.responses }} 个响应 / {{ mappingDetail.udp_policy.timeout_ms }} 毫秒</template>
        </a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.enabled && mappingDetail.listening === false" label="状态">
          {{ native ? '端口尚未绑定' : '服务端未开启原生入口' }}
          <a-button v-if="native && canConfigure" type="link" :disabled="busy" @click="retryMapping(mappingDetail)">重试监听</a-button>
        </a-descriptions-item>
        <a-descriptions-item label="活跃会话">{{ detailMetrics?.active ?? 0 }}</a-descriptions-item>
        <a-descriptions-item label="累计建连 / 失败">{{ detailMetrics?.established ?? '0' }} / {{ detailMetrics?.failed ?? '0' }}</a-descriptions-item>
        <a-descriptions-item label="上行 / 下行字节">{{ detailMetrics?.upload ?? '0' }} / {{ detailMetrics?.download ?? '0' }}</a-descriptions-item>
        <a-descriptions-item v-if="mappingDetail.kind === 'udp' || mappingDetail.kind === 'sudp'" label="上行 / 下行数据报">{{ detailMetrics?.datagrams_up ?? '0' }} / {{ detailMetrics?.datagrams_down ?? '0' }}</a-descriptions-item>
      </a-descriptions>
    </a-modal>
    <a-modal :open="dialog !== null" :title="dialog === 'mapping' ? (editingMapping ? '编辑穿透映射' : '新建穿透映射') : dialog === 'device' ? '注册设备' : dialog === 'account' ? '新建账号' : '修改密码'" :confirm-loading="busy" ok-text="保存" @cancel="dialog = null" @ok="submit">
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <a-form v-if="dialog === 'mapping'" :model="mapping" layout="vertical" @finish="submit">
        <a-form-item label="名称" name="label" html-for="mapping-label"><a-input id="mapping-label" v-model:value="mapping.label" maxlength="60" /></a-form-item>
        <a-form-item label="外部入口">
          <a-select aria-label="外部入口" v-model:value="ingress" :options="ingressOptions" :disabled="editingMapping" @change="selectIngress" />
        </a-form-item>
        <a-form-item :label="ingress === 'wss' ? 'WSS 路径' : '映射标识'" name="path" html-for="mapping-path">
          <a-input id="mapping-path" v-model:value="mapping.path" placeholder="/ssh" :readonly="editingMapping" />
        </a-form-item>
        <a-form-item label="业务类型" html-for="mapping-kind" :extra="isPrivate(mapping.kind) ? '私有访问仅对已授权的访问设备开放。' : undefined">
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
      <a-form v-else-if="dialog === 'device'" :model="invite" layout="vertical" @finish="submit">
        <a-form-item label="设备名称"><a-input v-model:value="invite.label" maxlength="60" /></a-form-item>
        <a-form-item label="角色"><a-select v-model:value="invite.role" :options="[{ label: '提供端', value: 'provider' }, { label: '访问端', value: 'visitor' }]" /></a-form-item>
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
    <a-modal :open="credentials !== null" title="一次性注册授权" :cancel-button-props="{ style: { display: 'none' } }" ok-text="已保存" @cancel="credentials = null" @ok="credentials = null">
      <p>将令牌保存到客户端上的临时文件，10 分钟内使用。</p>
      <a-input :value="credentials?.token" aria-label="一次性注册令牌" readonly />
    </a-modal>
  </a-config-provider>
</template>
