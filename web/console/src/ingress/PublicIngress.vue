<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { Modal, message } from 'ant-design-vue'
import HealthStatus from './health/HealthStatus.vue'
import type { Account, Client } from '../api'
import { getEndpoints, type EndpointNode } from '../endpoints/api'
import { healthLabels, healthLabel, healthDetails } from './health/status'
import { useConsole } from '../store'
import type { ConfigurationFilters } from '../history/configuration/api'
import { getSecurity, type SecurityResources } from './api'
import SecurityBindingEditor from './SecurityBindingEditor.vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import PublicRouteEditor from './PublicRouteEditor.vue'
import RouteConfigExport from './nginx/RouteConfigExport.vue'
import { websocketOnly } from './route/web-target'
import { domainCertificate, requiresCertificate, routeChoice } from './route/endpoint-route'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { mappingCompressionText, mappingRelayText } from '../operations/mapping-fields'
import { SERVER_PROVIDER, SERVER_PROVIDER_LABEL } from '../operations/server-provider'
import {
  publicRoutePathPrefix, getPublicDomains, getPublicRoutes, publicRouteKinds, endpointProtocols, removePublicRoute,
  savePublicRoute, type PublicDomain, type PublicHealth, type PublicRouteConfig, type PublicRouteInfo,
} from './public-api'

const props = defineProps<{ account: Account; devices: Client[]; canConfigure: boolean; createRevision: number }>()
const emit = defineEmits<{ history: [filters: ConfigurationFilters]; domains: [] }>()
const consoleState = useConsole()
const domains = ref<PublicDomain[]>([])
const routes = ref<PublicRouteInfo[]>([])
const endpointNodes = ref<EndpointNode[]>([])
const endpointError = ref('')
const endpointNames = computed(() => new Map(endpointNodes.value.map(node => [node.id, node.name])))
function ingressText(config: PublicRouteConfig) {
  const ids = config.ingress_endpoints
  return ids?.length ? '端点 · ' + ids.map(id => endpointNames.value.get(id) ?? id).join('、') : '服务端'
}
const security = ref<SecurityResources>()
const loaded = ref(false)
const busy = ref(false)
const pageError = ref('')
const formError = ref('')
const filter = ref('')
const editor = ref<'route' | 'group'>()
const current = ref<PublicRouteInfo>()
const exported = ref<PublicRouteConfig>()
const healthRouteId = ref<string>()
const bindingDirty = ref(false)
const bindingSaving = ref(false)
const devicesById = computed(() => new Map(props.devices.map(device => [device.id, device])))
const healthRoute = computed(() => routes.value.find(row => row.route.id === healthRouteId.value))
const healthMembers = computed(() => {
  const row = healthRoute.value
  if (!row) return []
  if (row.members) return row.members
  const { provider, target } = row.route.config
  return [{ provider, target, online: devicesById.value.get(provider)?.online, health: row.health }]
})
const mine = computed(() => domains.value.filter(item => item.owner === props.account.username))
const canCreateRoute = computed(() => mine.value.length > 0)
let handledCreateRevision = 0
watch([() => props.createRevision, () => loaded.value && !busy.value], ([revision, ready]) => {
  if (!ready || revision === handledCreateRevision) return
  handledCreateRevision = revision
  if (revision > 0 && canCreateRoute.value) show('route')
}, { immediate: true, flush: 'post' })
// 公网路由详情只提供首个绑定，列表与编辑均使用完整的有序绑定。
const routeGroups = computed(() => {
  const labels = new Map(security.value?.groups.map(group => [
    group.id, group.enabled ? group.name : `${group.name}（已停用）`,
  ]))
  const result = new Map<string, string[]>()
  for (const item of security.value?.bindings ?? []) {
    if (!item.path.startsWith(publicRoutePathPrefix)) continue
    const id = item.path.slice(publicRoutePathPrefix.length)
    const list = result.get(id) ?? []
    list.push(labels.get(item.group_id) ?? '安全组已不存在')
    result.set(id, list)
  }
  return result
})
const groupText = (id: string) => routeGroups.value.get(id)?.join('、') ?? '未绑定'
const kind = ref<ReturnType<typeof routeChoice>>()
const status = ref<string>()
const routeKinds = [...publicRouteKinds, ...endpointProtocols]
const kindLabels = new Map(routeKinds.map(item => [item.value, item.label]))
function entryText(config: PublicRouteConfig) {
  if (config.listen_port == null) return '缺少业务端口'
  const udp = config.endpoint_protocol === 'quic' || config.endpoint_protocol === 'udp'
  if (config.kind !== 'http') return `${config.listen_port}/${udp ? 'UDP' : 'TCP'}`
  const mode = websocketOnly(config.target) ? (config.web_tls ? 'WSS' : 'WS') : (config.web_tls ? 'HTTPS / WSS' : 'HTTP / WS')
  return `${mode} · ${config.listen_port}${config.web_http3 ? ' · HTTP/3' : ''}`
}
const statuses = ['监听就绪', '未监听', '已停用'].map(value => ({ value, label: value }))
function routeStatus(row: PublicRouteInfo) {
  if (!row.route.config.enabled) return '已停用'
  return row.listening ? '监听就绪' : '未监听'
}
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => routes.value.filter(row => {
  const { config, requires_password } = row.route
  const choice = routeChoice(config)
  return (!kind.value || choice === kind.value) && (!status.value || routeStatus(row) === status.value)
    && matchesKeyword(filter.value, config.label, config.host, config.path, choice, kindLabels.get(choice), ingressText(config),
      entryText(config), config.target,
      ...(config.backends ?? []).map(backend => backend.target), requires_password ? 'Basic' : undefined,
      config.proxy_protocol ? '转发来源地址' : undefined,
      groupText(row.route.id),
      config.provider === SERVER_PROVIDER ? SERVER_PROVIDER_LABEL
        : mappingRelayText({ ...row, relay_protocol: config.relay_protocol }, Boolean(config.backends?.length)),
      config.provider === SERVER_PROVIDER ? undefined : mappingCompressionText({ ...row, relay_compression: config.relay_compression }),
      healthLabel(row.health.status).title, routeStatus(row))
}), () => [filter.value, kind.value, status.value, props.account.username])
const memberKeyword = ref('')
const memberHealth = ref<PublicHealth['status']>()
const healthOptions = Object.entries(healthLabels).map(([value, { title: label }]) => ({ value, label }))
const memberPage = useListPage(() => healthMembers.value.filter(row => (!memberHealth.value || row.health.status === memberHealth.value)
  && matchesKeyword(memberKeyword.value, row.provider === SERVER_PROVIDER ? SERVER_PROVIDER_LABEL : devicesById.value.get(row.provider)?.label ?? row.provider, row.target,
    row.provider === SERVER_PROVIDER ? undefined : row.online == null ? '未知' : row.online ? '在线' : '离线',
    healthLabel(row.health.status).title, healthDetails(row.health))),
  () => [memberKeyword.value, memberHealth.value, healthRouteId.value])
async function refresh() {
  const [updatedDomains, snapshot, resources, nodes] = await Promise.all([
    getPublicDomains(), getPublicRoutes(), getSecurity(), getEndpoints().catch(() => undefined),
  ])
  endpointError.value = nodes ? '' : '端点列表加载失败，请刷新后重试。已有端点仍保留原绑定。'
  endpointNodes.value = nodes?.endpoints ?? []
  domains.value = updatedDomains
  routes.value = snapshot.routes
  security.value = resources
  loaded.value = true
}

async function run(operation: () => Promise<void>, form = false) {
  if (busy.value) return
  const error = form ? formError : pageError
  error.value = ''
  busy.value = true
  try {
    await operation()
  } catch (reason) {
    const displayed = form && editor.value ? formError : pageError
    displayed.value = reason instanceof Error ? reason.message : '操作失败，请重试'
  } finally {
    busy.value = false
  }
}

function show(kind: NonNullable<typeof editor.value>, row?: PublicRouteInfo) {
  if (!props.canConfigure) return
  formError.value = ''
  current.value = row
  bindingDirty.value = false
  bindingSaving.value = false
  editor.value = kind
}

function saveRoute(config: PublicRouteConfig, password?: string) {
  if (!props.canConfigure) return
  void run(async () => {
    if (requiresCertificate(config) && config.enabled) {
      domains.value = await getPublicDomains()
      const certificate = domainCertificate(mine.value, config.host)
      if (!certificate || certificate.expires_at * 1000 <= Date.now()) {
        throw new Error('此协议需要有效的域名证书，请先在「SSL证书」中签发或上传，并在「域名管理」中完成关联。')
      }
    }
    await savePublicRoute(config, password, current.value?.route)
    editor.value = undefined
    message.success('已保存公网路由')
    await refresh()
  }, true)
}

function bound(resources: SecurityResources) {
  security.value = resources
  editor.value = undefined
}

function confirmDelete(title: string, detail: string, remove: () => Promise<unknown>) {
  Modal.confirm({
    centered: true, autoFocusButton: 'cancel', maskClosable: false,
    title, content: detail, okText: '删除', cancelText: '取消', okType: 'danger',
    onOk: () => run(async () => {
      await remove()
      message.success('已删除')
      await refresh()
    }),
  })
}

function deleteRoute(row: PublicRouteInfo) {
  if (!props.canConfigure) return
  confirmDelete(`删除 ${row.route.config.label}？`, '删除后将关闭存量连接。', () => removePublicRoute(row.route.id))
}

onMounted(() => void run(refresh))
</script>

<template>
  <section class="public-ingress">
    <a-alert v-if="pageError" type="error" show-icon :message="pageError" />
    <section class="table-panel">
      <div class="toolbar">
        <h2>业务路由</h2>
        <a-space wrap>
          <a-input v-model:value="filter" aria-label="筛选公网路由" placeholder="搜索名称、域名、端口或目标" allow-clear />
          <a-select v-model:value="kind" aria-label="按类型筛选业务路由" placeholder="全部类型" :options="routeKinds" allow-clear />
          <a-select v-model:value="status" aria-label="按状态筛选公网路由" placeholder="全部状态" :options="statuses" allow-clear />
          <a-button :loading="busy" @click="run(refresh)">刷新</a-button>
          <a-button v-if="canConfigure" type="primary" :disabled="busy || !canCreateRoute" @click="show('route')">新建路由</a-button>
        </a-space>
      </div>
      <p class="route-help">不选择端点时由服务端监听。选择多个端点时，所有端点共用同一套入口协议和端口配置。</p>
      <a-alert v-if="endpointError" type="warning" show-icon :message="endpointError" />
      <a-alert v-if="loaded && canConfigure && !canCreateRoute" type="info" show-icon message="请先登记业务域名。">
        <template #action><a-button size="small" @click="emit('domains')">域名管理</a-button></template>
      </a-alert>
      <business-table :data="visibleRows" :loading="busy" stripe empty-text="没有符合条件的公网路由" :first-row="((page) - 1) * (pageSize)">
        <vxe-column title="名称" min-width="140"><template #default="{ row }">{{ row.route.config.label }}</template></vxe-column>
        <vxe-column title="域名与路径" min-width="210" class-name="wrap-table-cell"><template #default="{ row }">
          <span class="mono">{{ row.route.config.host }}{{ row.route.config.kind === 'http' ? row.route.config.path : '' }}</span>
          <a-tag v-if="row.route.requires_password">Basic</a-tag>
          <a-tag v-if="row.route.config.proxy_protocol">转发来源地址</a-tag>
          <div v-if="row.route.config.kind === 'http'" class="health-detail">上游 {{ row.route.config.target }}</div>
        </template></vxe-column>
        <vxe-column title="入口与监听端口" min-width="190" class-name="wrap-table-cell"><template #default="{ row }">
          {{ kindLabels.get(routeChoice(row.route.config)) }}
          <div class="health-detail">{{ entryText(row.route.config) }}</div>
          <div class="health-detail">{{ ingressText(row.route.config) }}</div>
        </template></vxe-column>
        <vxe-column title="连接方式" min-width="165"><template #default="{ row }">
          <span v-if="row.route.config.provider === SERVER_PROVIDER">{{ SERVER_PROVIDER_LABEL }}</span>
          <template v-else>
            <div>{{ mappingRelayText({ ...row, relay_protocol: row.route.config.relay_protocol }, Boolean(row.route.config.backends?.length)) }}</div>
            <div>压缩 {{ mappingCompressionText({ ...row, relay_compression: row.route.config.relay_compression }) }}</div>
          </template>
        </template></vxe-column>
        <vxe-column title="接入状态" width="118"><template #default="{ row }">
          <a-tag :color="row.route.config.enabled && row.listening ? 'green' : undefined">{{ routeStatus(row) }}</a-tag>
        </template></vxe-column>
        <vxe-column title="健康检查" width="166"><template #default="{ row }">
          <a-space direction="vertical" :size="0" align="start">
            <HealthStatus :health="row.health" :kind="row.route.config.health_check?.kind" />
            <a-button type="link" size="small" class="backend-link"
              :aria-label="`查看 ${row.route.config.label} 的后端状态`" @click="healthRouteId = row.route.id">
              {{ 1 + (row.route.config.backends?.length ?? 0) }} 个后端
            </a-button>
          </a-space>
        </template></vxe-column>
        <vxe-column title="实时连接" width="100" field="metrics.active" />
        <vxe-column title="安全组" min-width="128" class-name="wrap-table-cell"><template #default="{ row }">{{ groupText(row.route.id) }}</template></vxe-column>
        <vxe-column title="操作" :width="canConfigure ? 320 : 115"><template #default="{ row }">
          <a-button v-if="canConfigure" type="link" size="small" :disabled="busy" @click="show('route', row)">编辑</a-button>
          <a-button v-if="canConfigure && row.route.config.kind === 'http'" type="link" size="small" :disabled="busy"
            :aria-label="'导出配置 ' + row.route.config.label" @click="exported = row.route.config">导出</a-button>
          <a-button v-if="canConfigure" type="link" size="small" :disabled="busy" @click="show('group', row)">安全组</a-button>
          <a-button v-if="canConfigure" danger type="link" size="small" :disabled="busy" @click="deleteRoute(row)">删除</a-button>
          <a-button v-if="consoleState.can('page.configurationHistory')" type="link" size="small" @click="emit('history', { kind: 'public_route', resource: row.route.id })">配置记录</a-button>
        </template></vxe-column>
      </business-table>
      <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    </section>
    <a-modal :open="Boolean(healthRoute)" :title="`${healthRoute?.route.config.label ?? ''} · 后端状态`"
      :width="780" :footer="null" :mask-closable="false" @cancel="healthRouteId = undefined">
      <div class="toolbar">
        <span>{{ healthMembers.length }} 个后端</span>
        <a-button :loading="busy" @click="run(refresh)">刷新状态</a-button>
      </div>
      <a-alert v-if="pageError" :message="pageError" type="error" show-icon />
      <div class="tools">
        <a-input-search v-model:value="memberKeyword" aria-label="搜索后端" placeholder="搜索提供端、地址或状态" allow-clear />
        <a-select v-model:value="memberHealth" aria-label="按健康状态筛选后端" placeholder="全部健康状态" :options="healthOptions" allow-clear />
      </div>
      <business-table :data="memberPage.visibleRows.value" stripe empty-text="暂无后端状态" :first-row="((memberPage.page.value) - 1) * (memberPage.pageSize.value)">
        <vxe-column title="提供端" min-width="130" class-name="wrap-table-cell"><template #default="{ row }">
          {{ row.provider === SERVER_PROVIDER ? SERVER_PROVIDER_LABEL : devicesById.get(row.provider)?.label ?? row.provider }}
        </template></vxe-column>
        <vxe-column title="目标地址" min-width="140" class-name="wrap-table-cell"><template #default="{ row }">
          <code class="mono">{{ row.target }}</code>
        </template></vxe-column>
        <vxe-column v-if="healthRoute?.route.config.provider !== SERVER_PROVIDER" title="设备状态" width="90"><template #default="{ row }">
          <a-tag :color="row.online ? 'green' : undefined">{{ row.online == null ? '未知' : row.online ? '在线' : '离线' }}</a-tag>
        </template></vxe-column>
        <vxe-column title="健康检查" min-width="220"><template #default="{ row }">
          <a-tag :color="healthLabel(row.health.status).color">{{ healthLabel(row.health.status).title }}</a-tag>
          <div v-if="healthDetails(row.health)" class="health-detail">{{ healthDetails(row.health) }}</div>
        </template></vxe-column>
      </business-table>
      <ListPagination :page="memberPage.page.value" :page-size="memberPage.pageSize.value" :total="memberPage.total.value" @change="memberPage.setPage" />
    </a-modal>
    <PublicRouteEditor v-if="canConfigure && editor === 'route'" :key="current?.route.id ?? 'new'" :route="current?.route"
      :domains="mine" :devices="devices" :busy="busy" :error="formError" :endpoint-nodes="endpointNodes" :endpoint-error="endpointError"
      @close="editor = undefined" @save="saveRoute" @domains="emit('domains')" />
    <RouteConfigExport v-if="canConfigure && exported" :config="exported" @close="exported = undefined" />
    <BusinessDrawer v-if="canConfigure && editor === 'group' && current" title="绑定安全组" :width="580" modal
      :description="current.route.config.label" :busy="bindingSaving" :dirty="bindingDirty" @close="editor = undefined">
      <SecurityBindingEditor :key="current.route.id" :id="current.route.id" resource="public" :can-bind="canConfigure"
        @saving="bindingSaving = $event" @dirty="bindingDirty = $event" @bound="bound" />
    </BusinessDrawer>
  </section>
</template>

<style scoped>
.public-ingress { display: grid; gap: 16px; }
.toolbar { display: flex; gap: 12px; align-items: center; justify-content: space-between; flex-wrap: wrap; margin: 0 0 12px; }
.toolbar h2 { font-size: 16px; margin: 0; }
.table-panel { min-width: 0; }
.table-panel .ant-alert { margin-bottom: 12px; }
.mono { font-family: ui-monospace, monospace; }
.backend-link { padding-inline: 0; }
.health-detail { color: var(--console-muted); white-space: normal; }
.route-help { color: var(--console-muted); margin: 0 0 12px; }
</style>
