<script setup lang="ts">
import { computed, defineAsyncComponent, ref } from 'vue'
import { Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import type { Client, Mapping, RouteMetrics } from '../../api'
import type { ConfigurationFilters } from '../../history/configuration/api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { useConsole } from '../../store'
import MappingApplyStatus from '../MappingApplyStatus.vue'
import { mappingCompressionText, mappingRelayText } from '../mapping-fields'

const MappingBandwidth = defineAsyncComponent(() => import('../MappingBandwidth.vue'))
const MappingQuota = defineAsyncComponent(() => import('../MappingQuota.vue'))
const MappingVisitorAccess = defineAsyncComponent(() => import('../MappingVisitorAccess.vue'))
const NativeRouteBackends = defineAsyncComponent(() => import('../NativeRouteBackends.vue'))
const ConfigurationHistory = defineAsyncComponent(() => import('../../history/configuration/ConfigurationHistory.vue'))

const props = defineProps<{
  mapping: Mapping
  detailsTab: 'overview' | 'access'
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
const providerLabel = computed(() => props.devices.find(device => device.id === props.mapping.provider)?.label ?? props.mapping.provider)
</script>

<template>
  <BusinessDrawer :title="mapping.label" :width="920" @close="emit('close')">
    <template #summary>{{ mapping.kind.toUpperCase() }} · {{ mapping.target }}</template>
    <a-tabs v-model:active-key="tab">
      <a-tab-pane key="overview" tab="概况">
        <a-descriptions class="mapping-facts" :column="1" size="small" bordered>
          <a-descriptions-item :label="mapping.port == null ? '映射路径' : '外部入口'">{{ mapping.port == null ? mapping.path : publicPort(mapping.port) }}</a-descriptions-item>
          <a-descriptions-item v-if="mapping.port != null" label="映射标识">{{ mapping.path }}</a-descriptions-item>
          <a-descriptions-item label="目标客户端">{{ providerLabel }}</a-descriptions-item>
          <a-descriptions-item label="内网目标">{{ mapping.target }}</a-descriptions-item>
          <a-descriptions-item label="工作中继">{{ mappingRelayText(mapping) }}</a-descriptions-item>
          <a-descriptions-item label="中继压缩">{{ mappingCompressionText(mapping) }}</a-descriptions-item>
          <a-descriptions-item label="配置生效">
            <MappingApplyStatus :config="mapping" detail />
            <a-button v-if="state.can('page.configurationHistory')" type="link" @click="emit('history', { kind: 'mapping', resource: mapping.path })">配置履历</a-button>
            <a-button type="link" @click="emit('versions')">历史版本</a-button>
            <a-button v-if="state.can('mappings.edit') && mapping.config_state === 'failed' && mapping.desired_mapping" type="link"
              :disabled="busy" @click="emit('edit')">编辑并重试</a-button>
          </a-descriptions-item>
          <a-descriptions-item v-if="mapping.drain_until && mapping.drain_until * 1000 > (observedAt ?? Date.now())" label="排空截止">
            {{ new Date(mapping.drain_until * 1000).toLocaleString('zh-CN') }}
            <a-button v-if="state.can('mappings.edit') && !mapping.enabled" type="link" danger
              @click="emit('disable')">立即结束排空</a-button>
          </a-descriptions-item>
          <a-descriptions-item v-if="mapping.port != null && (mapping.kind === 'tcp' || mapping.kind === 'udp')" label="PROXY protocol">
            {{ mapping.proxy_protocol ?? '关闭' }}
          </a-descriptions-item>
          <a-descriptions-item v-if="mapping.udp_policy" label="UDP 回包预算">
            <template v-if="!mapping.udp_policy.responses || !mapping.udp_policy.timeout_ms">只转发请求</template>
            <template v-else>{{ mapping.udp_policy.responses }} 个响应 / {{ mapping.udp_policy.timeout_ms }} 毫秒</template>
          </a-descriptions-item>
          <a-descriptions-item v-if="mapping.enabled && mapping.listening === false" label="状态">
            {{ native ? '端口尚未绑定' : '服务端未开启原生入口' }}
            <a-button v-if="native && state.can('mappings.edit')" type="link" :disabled="busy" @click="emit('retry')">重试监听</a-button>
          </a-descriptions-item>
          <a-descriptions-item label="活跃会话">{{ detailMetrics?.active ?? 0 }}</a-descriptions-item>
          <a-descriptions-item label="累计建连 / 失败">{{ detailMetrics?.established ?? '0' }} / {{ detailMetrics?.failed ?? '0' }}</a-descriptions-item>
          <a-descriptions-item label="上行 / 下行字节">{{ detailMetrics?.upload ?? '0' }} / {{ detailMetrics?.download ?? '0' }}</a-descriptions-item>
          <a-descriptions-item v-if="mapping.kind === 'udp' || mapping.kind === 'sudp'" label="上行 / 下行数据报">{{ detailMetrics?.datagrams_up ?? '0' }} / {{ detailMetrics?.datagrams_down ?? '0' }}</a-descriptions-item>
        </a-descriptions>
      </a-tab-pane>
      <a-tab-pane v-if="mapping.port == null && state.can('page.mappings')" key="access" tab="访问授权">
        <MappingVisitorAccess :key="mapping.path" :mapping="mapping" :can-configure="state.can('mappings.configureVisitors')"
          :devices="devices" :mappings="state.mappings" @history="emit('history', $event)" />
      </a-tab-pane>
      <a-tab-pane v-if="mapping.port != null" key="backends" tab="负载与健康">
        <NativeRouteBackends :key="mapping.path" :mapping="mapping" :devices="devices"
          :can-configure="state.can('mappings.configure')" />
      </a-tab-pane>
      <a-tab-pane key="traffic" tab="限速与配额">
        <MappingBandwidth :key="mapping.path" :mapping="mapping" :can-configure="state.can('mappings.configure')" />
        <MappingQuota :key="mapping.path" :mapping="mapping" :can-configure="state.can('mappings.configure')" />
      </a-tab-pane>
      <a-tab-pane v-if="state.can('page.configurationHistory')" key="changes" tab="配置履历">
        <ConfigurationHistory :locked-filters="{ kind: 'mapping', resource: mapping.path }" />
      </a-tab-pane>
    </a-tabs>
  </BusinessDrawer>
</template>

<style scoped>
.mapping-facts :deep(.ant-descriptions-view) { overflow-wrap: anywhere; }
</style>
