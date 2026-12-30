<script setup lang="ts">
import { computed, defineAsyncComponent, ref } from 'vue'
import { Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import type { Client, Mapping, RouteMetrics } from '../../api'
import { byteDisplayUnit, byteParts, formatCount, formatDuration } from '../../display/quantities'
import type { ConfigurationFilters } from '../../history/configuration/api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { useConsole } from '../../store'
import MappingApplyStatus from '../MappingApplyStatus.vue'
import { SERVER_PROVIDER, SERVER_PROVIDER_LABEL } from '../server-provider'
import { mappingCompressionText, mappingRelayText } from '../mapping-fields'
import { businessProtocolText, firstDataText } from '../mapping-editor/native-admission'

const MappingBandwidth = defineAsyncComponent(() => import('../MappingBandwidth.vue'))
const MappingQuota = defineAsyncComponent(() => import('../MappingQuota.vue'))
const MappingConnectionQuota = defineAsyncComponent(() => import('../MappingConnectionQuota.vue'))
const MappingVisitorAccess = defineAsyncComponent(() => import('../MappingVisitorAccess.vue'))
const NativeRouteBackends = defineAsyncComponent(() => import('../NativeRouteBackends.vue'))
const ConfigurationHistory = defineAsyncComponent(() => import('../../history/configuration/ConfigurationHistory.vue'))
const SecurityBindingEditor = defineAsyncComponent(() => import('../../ingress/SecurityBindingEditor.vue'))
const ActiveLinks = defineAsyncComponent(() => import('../active-links/ActiveLinks.vue'))

const props = defineProps<{
  mapping: Mapping
  detailsTab: 'overview' | 'access' | 'backends'
  detailMetrics?: RouteMetrics
  devices: Client[]
  busy: boolean
  observedAt?: number
  native: boolean
  publicPort: (port: number) => string
}>()
const emit = defineEmits<{
  close: []
  edit: []
  retry: []
  versions: []
  disable: []
  history: [filters: ConfigurationFilters]
}>()
const state = useConsole()
const tab = ref(props.detailsTab)
const securityDirty = ref(false)
const securitySaving = ref(false)
// 权限变化时销毁旧编辑器及其弹窗，重新按当前权限获取可见配置。
const canConfigure = computed(() => state.can('mappings.configure'))
const canConfigureVisitors = computed(() => state.can('mappings.configureVisitors'))
const editorKey = computed(() => `${props.mapping.path}:${canConfigure.value}`)
const serverDirect = computed(() => props.mapping.provider === SERVER_PROVIDER)
const providerLabel = computed(() => serverDirect.value ? SERVER_PROVIDER_LABEL : props.devices.find(device => device.id === props.mapping.provider)?.label ?? props.mapping.provider)
const traffic = computed(() => {
  const { upload, download } = props.detailMetrics ?? {}
  const unit = byteDisplayUnit((Number(upload) || 0) >= (Number(download) || 0) ? upload : download)
  const readings = [upload, download].map(value => {
    const parts = byteParts(value, unit)
    return parts.unit ? `${parts.value} ${parts.unit}` : parts.value
  })
  return {
    text: readings.join(' / '),
    title: props.detailMetrics ? `上行 ${formatCount(upload)} B / 下行 ${formatCount(download)} B` : undefined,
  }
})
</script>

<template>
  <BusinessDrawer :title="mapping.label" :width="920" :dirty="securityDirty" :busy="securitySaving" @close="emit('close')">
    <template #summary>{{ mapping.kind.toUpperCase() }} · {{ mapping.target }}</template>
    <a-tabs v-model:active-key="tab">
      <a-tab-pane key="overview" tab="概况">
        <a-descriptions class="mapping-facts" :column="1" size="small" bordered>
          <a-descriptions-item :label="mapping.port == null ? '映射路径' : '外部入口'">{{ mapping.port == null ? mapping.path : publicPort(mapping.port) }}</a-descriptions-item>
          <a-descriptions-item v-if="mapping.port != null" label="映射标识">{{ mapping.path }}</a-descriptions-item>
          <a-descriptions-item label="提供端">{{ providerLabel }}</a-descriptions-item>
          <a-descriptions-item label="目标地址">{{ mapping.target }}</a-descriptions-item>
          <a-descriptions-item v-if="mapping.port != null" label="业务协议">{{ businessProtocolText(mapping) }}</a-descriptions-item>
          <a-descriptions-item v-if="mapping.port != null && mapping.kind === 'tcp'" label="首包超时">{{ firstDataText(mapping) }}</a-descriptions-item>
          <a-descriptions-item v-if="!serverDirect" label="工作中继">{{ mappingRelayText(mapping) }}</a-descriptions-item>
          <a-descriptions-item v-if="!serverDirect" label="中继压缩">{{ mappingCompressionText(mapping) }}</a-descriptions-item>
          <a-descriptions-item label="配置生效">
            <MappingApplyStatus :config="mapping" detail />
            <a-button v-if="state.can('page.configurationHistory')" type="link" @click="emit('history', { kind: 'mapping', resource: mapping.path })">配置记录</a-button>
            <a-button type="link" @click="emit('versions')">历史版本</a-button>
            <a-button v-if="state.can('mappings.edit') && mapping.config_state === 'failed' && mapping.desired_mapping" type="link"
              :disabled="busy" @click="emit('edit')">编辑并重试</a-button>
          </a-descriptions-item>
          <a-descriptions-item v-if="mapping.drain_until && mapping.drain_until * 1000 > (observedAt ?? Date.now())" label="排空截止">
            {{ new Date(mapping.drain_until * 1000).toLocaleString('zh-CN') }}
            <a-button v-if="state.can('mappings.edit') && !mapping.enabled" type="link" danger
              @click="emit('disable')">立即结束排空</a-button>
          </a-descriptions-item>
          <a-descriptions-item v-if="mapping.port != null && (mapping.kind === 'tcp' || mapping.kind === 'udp')" label="转发来源地址">
            {{ mapping.proxy_protocol ? '开启' : '关闭' }}
          </a-descriptions-item>
          <a-descriptions-item v-if="mapping.udp_policy" label="UDP 回包预算">
            <template v-if="!mapping.udp_policy.responses || !mapping.udp_policy.timeout_ms">只转发请求</template>
            <template v-else>{{ formatCount(mapping.udp_policy.responses) }} 个响应 / {{ formatDuration(mapping.udp_policy.timeout_ms) }}</template>
          </a-descriptions-item>
          <a-descriptions-item v-if="mapping.enabled && mapping.listening === false" label="状态">
            {{ native ? '端口尚未绑定' : '服务端未开启原生入口' }}
            <a-button v-if="native && state.can('mappings.edit')" type="link" :disabled="busy" @click="emit('retry')">重试监听</a-button>
          </a-descriptions-item>
          <a-descriptions-item label="活跃会话">{{ formatCount(detailMetrics?.active) }}</a-descriptions-item>
          <a-descriptions-item label="累计建连 / 失败">{{ formatCount(detailMetrics?.established) }} / {{ formatCount(detailMetrics?.failed) }}</a-descriptions-item>
          <a-descriptions-item label="上行 / 下行流量"><span :title="traffic.title">{{ traffic.text }}</span></a-descriptions-item>
          <a-descriptions-item v-if="mapping.kind === 'udp' || mapping.kind === 'sudp'" label="上行 / 下行数据报">{{ formatCount(detailMetrics?.datagrams_up) }} / {{ formatCount(detailMetrics?.datagrams_down) }}</a-descriptions-item>
        </a-descriptions>
      </a-tab-pane>
      <a-tab-pane v-if="mapping.port == null && state.can('page.mappings')" key="access" tab="访问授权">
        <MappingVisitorAccess :key="editorKey + ':' + canConfigureVisitors" :mapping="mapping" :can-configure="canConfigureVisitors"
          :devices="devices" :mappings="state.mappings" @history="emit('history', $event)" />
      </a-tab-pane>
      <a-tab-pane v-if="mapping.port != null" key="backends" tab="健康检查与负载">
        <NativeRouteBackends :key="editorKey" :mapping="mapping" :devices="devices" :can-configure="canConfigure" />
      </a-tab-pane>
      <a-tab-pane key="security" tab="安全组">
        <SecurityBindingEditor :id="mapping.path" resource="mapping" :mapping="mapping" :can-configure="state.can('mappings.edit')"
          :can-bind="state.can('mappings.edit') || state.can('security.manage')"
          @saving="securitySaving = $event" @dirty="securityDirty = $event" />
      </a-tab-pane>
      <a-tab-pane key="sessions" tab="活动会话">
        <ActiveLinks :mappings="state.mappings" :device-label="id => props.devices.find(device => device.id === id)?.label ?? id" :path="mapping.path" />
      </a-tab-pane>
      <a-tab-pane key="traffic" tab="限速与配额">
        <MappingBandwidth :key="editorKey + ':bandwidth'" :mapping="mapping" :can-configure="canConfigure" />
        <MappingQuota :key="editorKey + ':quota'" :mapping="mapping" :can-configure="canConfigure" />
        <MappingConnectionQuota v-if="mapping.port != null && (mapping.kind === 'tcp' || mapping.kind === 'udp')"
          :key="editorKey + ':connection-quota'" :mapping="mapping" :can-configure="canConfigure" />
      </a-tab-pane>
      <a-tab-pane v-if="state.can('page.configurationHistory')" key="changes" tab="配置记录">
        <ConfigurationHistory :locked-filters="{ kind: 'mapping', resource: mapping.path }" />
      </a-tab-pane>
    </a-tabs>
  </BusinessDrawer>
</template>

<style scoped>
.mapping-facts :deep(.ant-descriptions-view) { overflow-wrap: anywhere; }
</style>
