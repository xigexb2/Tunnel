<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { Modal, Tooltip, message } from 'ant-design-vue'
import { ApiError, type Account, type Client } from '../api'
import { useConsole } from '../store'
import type { ConfigurationFilters } from '../history/configuration/api'
import { getSecurity, type SecurityGroup } from './api'
import PublicRouteEditor from './PublicRouteEditor.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { mappingCompressionText, mappingRelayText } from '../operations/mapping-fields'
import {
  bindPublicGroup, getPublicDomains, getPublicRoutes, publicRouteKinds, removePublicRoute,
  savePublicRoute, type PublicDomain, type PublicEndpoints, type PublicHealth, type PublicRouteConfig,
  type PublicRouteInfo, type PublicSnapshot,
} from './public-api'

const props = defineProps<{ account: Account; devices: Client[]; canConfigure: boolean; createRevision: number }>()
const emit = defineEmits<{ history: [filters: ConfigurationFilters]; domains: [] }>()
const workspace = useConsole()
const domains = ref<PublicDomain[]>([])
const routes = ref<PublicRouteInfo[]>([])
const groups = ref<SecurityGroup[]>([])
const endpoints = ref<PublicEndpoints>({ http: null, https: null, https_terminate: null, https_http3: null })
const boundEndpoints = ref<PublicEndpoints>()
const listenerMode = ref<PublicSnapshot['listener_mode']>()
const loaded = ref(false)
const busy = ref(false)
const pageError = ref('')
const formError = ref('')
const filter = ref('')
const editor = ref<'route' | 'group'>()
const current = ref<PublicRouteInfo>()
const healthRouteId = ref<string>()
const selectedGroup = ref('')
const currentGroup = computed(() => current.value?.security_group_id ?? '')
const groupChanged = computed(() => !!current.value && selectedGroup.value !== currentGroup.value)
const unbindingGroup = computed(() => groupChanged.value && !selectedGroup.value)
const activeProject = computed(() => workspace.projects.find(project => project.id === workspace.project))
const devicesById = computed(() => new Map(props.devices.map(device => [device.id, device])))
const healthRoute = computed(() => routes.value.find(row => row.route.id === healthRouteId.value))
const healthMembers = computed(() => {
  const row = healthRoute.value
  if (!row) return []
  if (row.members) return row.members
  const { provider, target } = row.route.config
  return [{ provider, target, online: devicesById.value.get(provider)?.online, health: row.health }]
})
const mine = computed(() => {
  const owner = activeProject.value?.owner ?? props.account.username
  return domains.value.filter(item => item.owner === owner)
})
const canCreateRoute = computed(() => mine.value.length > 0 && props.devices.length > 0)
let handledCreateRevision = 0
watch([() => props.createRevision, () => loaded.value && !busy.value], ([revision, ready]) => {
  if (!ready || revision === handledCreateRevision) return
  handledCreateRevision = revision
  if (revision > 0 && canCreateRoute.value) show('route')
}, { immediate: true, flush: 'post' })
const groupLabels = computed(() => new Map(groups.value.map(group => [
  group.id, group.enabled ? group.name : `${group.name}（已停用）`,
])))
const stoppedGroups = computed(() => new Set(groups.value.filter(group => !group.enabled).map(group => group.id)))
const kind = ref<PublicRouteConfig['kind']>()
const status = ref<string>()
const kindLabels = new Map(publicRouteKinds.map(item => [item.value, item.label]))
function entryText(config: PublicRouteConfig) {
  if (config.kind === 'tcpmux') return config.listen_port == null ? '待选择业务端口' : `${config.listen_port}/TCP`
  if (config.listen_port == null) return ''
  const mode = config.web_tls ? 'HTTPS / WSS' : 'HTTP / WS'
  return `${mode} · ${config.listen_port}${config.web_http3 ? ' · HTTP/3' : ''}`
}
const statuses = ['监听就绪', '未监听', '已停用', '拒绝接入'].map(value => ({ value, label: value }))
function routeStatus(row: PublicRouteInfo) {
  if (row.route.config.enabled && row.security_group_id && stoppedGroups.value.has(row.security_group_id)) return '拒绝接入'
  return row.listening ? '监听就绪' : row.route.config.enabled ? '未监听' : '已停用'
}
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => routes.value.filter(row => {
  const { config, requires_password } = row.route
  return (!kind.value || config.kind === kind.value) && (!status.value || routeStatus(row) === status.value)
    && matchesKeyword(filter.value, config.label, config.host, config.path, config.kind, kindLabels.get(config.kind),
      entryText(config), config.target,
      ...(config.backends ?? []).map(backend => backend.target), requires_password ? 'Basic' : undefined,
      config.proxy_protocol ? 'PROXY ' + config.proxy_protocol : undefined,
      row.security_group_id ? groupLabels.value.get(row.security_group_id) : '未绑定',
      mappingRelayText({ ...row, relay_protocol: config.relay_protocol }, Boolean(config.backends?.length)),
      mappingCompressionText({ ...row, relay_compression: config.relay_compression }), healthLabel(row.health.status).title, routeStatus(row))
}), () => [filter.value, kind.value, status.value, workspace.project])
const listenerNames: Record<keyof PublicEndpoints, string> = {
  http: 'HTTP / WS', https_terminate: 'HTTPS / WSS', https_http3: 'HTTP/3', https: 'HTTPS 透传',
}
const listeners = computed(() => (Object.keys(listenerNames) as Array<keyof PublicEndpoints>).map(key => ({
  name: listenerNames[key], configured: endpoints.value[key], bound: boundEndpoints.value?.[key],
})))
const groupOptions = computed(() => [
  { value: '', label: '解除绑定' },
  ...Array.from(groupLabels.value, ([value, label]) => ({ value, label, disabled: stoppedGroups.value.has(value) })),
])
const healthLabels: Record<PublicHealth['status'], { title: string; color?: string }> = {
  disabled: { title: '未启用' },
  paused: { title: '已暂停' },
  waiting_for_listener: { title: '等待监听' },
  pending: { title: '待检查', color: 'processing' },
  healthy: { title: '健康', color: 'success' },
  degraded: { title: '探测失败', color: 'warning' },
  unhealthy: { title: '暂停接入', color: 'error' },
}
const healthReasons: Record<NonNullable<PublicHealth['reason']>, string> = {
  timeout: '健康检查超时',
  backend_connection_failed: '提供端离线或无法连接配置的目标',
  invalid_http_response: '目标未返回有效的 HTTP 响应',
  unexpected_http_status: '目标返回非 2xx 状态码',
}
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'short', timeStyle: 'medium' })

const memberKeyword = ref('')
const memberHealth = ref<PublicHealth['status']>()
const healthOptions = Object.entries(healthLabels).map(([value, { title: label }]) => ({ value, label }))
const memberPage = useListPage(() => healthMembers.value.filter(row => (!memberHealth.value || row.health.status === memberHealth.value)
  && matchesKeyword(memberKeyword.value, devicesById.value.get(row.provider)?.label ?? row.provider, row.target,
    row.online == null ? '未知' : row.online ? '在线' : '离线', healthLabel(row.health.status).title, healthDetails(row.health))),
  () => [memberKeyword.value, memberHealth.value, healthRouteId.value])
function healthLabel(state: PublicHealth['status']) {
  return Object.hasOwn(healthLabels, state) ? healthLabels[state] : { title: '未知健康状态' }
}

function healthDetails(health: PublicHealth) {
  if (health.checked_at_ms == null) return undefined
  const details = [`最近检查 ${dateTime.format(health.checked_at_ms)}`]
  if (health.reason) {
    const reason = Object.hasOwn(healthReasons, health.reason) ? healthReasons[health.reason] : '未知探测失败原因'
    details.push(reason, `连续失败 ${health.consecutive_failures} 次`)
  }
  if (health.http_status != null) details.push(`HTTP ${health.http_status}`)
  return details.join(' · ')
}

async function refresh() {
  const [updatedDomains, snapshot, security] = await Promise.all([getPublicDomains(), getPublicRoutes(), getSecurity()])
  domains.value = updatedDomains
  routes.value = snapshot.routes
  endpoints.value = snapshot.endpoints
  boundEndpoints.value = snapshot.bound_endpoints
  listenerMode.value = snapshot.listener_mode
  groups.value = security.groups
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
  if (kind === 'group') selectedGroup.value = row?.security_group_id ?? ''
  editor.value = kind
}

function saveRoute(config: PublicRouteConfig, password?: string) {
  if (!props.canConfigure) return
  void run(async () => {
    await savePublicRoute(config, password, current.value?.route)
    editor.value = undefined
    message.success('已保存公网路由')
    await refresh()
  }, true)
}

function saveGroup() {
  const id = current.value?.route.id
  if (!props.canConfigure || !id || !groupChanged.value) return
  void run(async () => {
    const target = groups.value.find(group => group.id === selectedGroup.value)
    const previous = groups.value.find(group => group.id === currentGroup.value)
    if ((selectedGroup.value && !target) || (currentGroup.value && !previous)) {
      throw new Error('安全组列表已变更，请刷新后重试')
    }
    try {
      await bindPublicGroup(id, target, previous)
    } catch (reason) {
      if (reason instanceof ApiError && reason.status === 409) {
        await refresh()
        current.value = routes.value.find(row => row.route.id === id)
        selectedGroup.value = currentGroup.value
      }
      throw reason
    }
    editor.value = undefined
    message.success(selectedGroup.value ? '安全组绑定已应用' : '安全组绑定已解除')
    await refresh()
  }, true)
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
    <details v-if="loaded" class="listener-panel">
      <summary>业务监听 <span v-if="listenerMode">{{ listenerMode === 'on_demand' ? '按路由启动' : '预先启动' }}</span></summary>
      <div class="listeners">
        <div v-for="listener in listeners" :key="listener.name" class="listener">
          <strong>{{ listener.name }}</strong>
          <span v-if="listener.bound || listener.configured" class="mono">{{ listener.bound || listener.configured }}</span>
          <a-tag v-if="listener.bound" color="green">已绑定</a-tag>
          <a-tag v-else-if="listener.configured">{{ boundEndpoints ? '尚未绑定' : '已配置' }}</a-tag>
          <a-tag v-else>未配置</a-tag>
        </div>
      </div>
    </details>
    <section class="table-panel">
      <div class="toolbar">
        <h2>业务路由</h2>
        <a-space wrap>
          <a-input v-model:value="filter" aria-label="筛选公网路由" placeholder="搜索名称、域名、路径或目标" allow-clear />
          <a-select v-model:value="kind" aria-label="按类型筛选业务路由" placeholder="全部类型" :options="publicRouteKinds" allow-clear />
          <a-select v-model:value="status" aria-label="按状态筛选公网路由" placeholder="全部状态" :options="statuses" allow-clear />
          <a-button :loading="busy" @click="run(refresh)">刷新</a-button>
          <a-button v-if="canConfigure" type="primary" :disabled="busy || !canCreateRoute" @click="show('route')">新建路由</a-button>
        </a-space>
      </div>
      <a-alert v-if="loaded && canConfigure && !canCreateRoute" type="info" show-icon>
        <template #message>
          {{ !mine.length ? '请先登记业务域名。' : '请先添加运行内网服务的客户端。' }}
        </template>
        <template v-if="!mine.length" #action><a-button size="small" @click="emit('domains')">域名与证书</a-button></template>
      </a-alert>
      <business-table :data="visibleRows" :loading="busy" stripe empty-text="没有符合条件的公网路由" :first-row="((page) - 1) * (pageSize)">
        <vxe-column title="名称" min-width="140"><template #default="{ row }">{{ row.route.config.label }}</template></vxe-column>
        <vxe-column title="域名与路径" min-width="210"><template #default="{ row }">
          <span class="mono">{{ row.route.config.host }}{{ row.route.config.kind === 'http' ? row.route.config.path : '' }}</span>
          <a-tag v-if="row.route.requires_password">Basic</a-tag>
          <a-tag v-if="row.route.config.proxy_protocol">PROXY {{ row.route.config.proxy_protocol }}</a-tag>
        </template></vxe-column>
        <vxe-column title="类型与监听端口" min-width="190"><template #default="{ row }">
          {{ kindLabels.get(row.route.config.kind) }}
          <div v-if="row.route.config.listen_port != null || row.route.config.kind === 'tcpmux'" class="health-detail">{{ entryText(row.route.config) }}</div>
        </template></vxe-column>
        <vxe-column title="工作中继" min-width="165"><template #default="{ row }">
          <div>{{ mappingRelayText({ ...row, relay_protocol: row.route.config.relay_protocol }, Boolean(row.route.config.backends?.length)) }}</div>
          <div>压缩 {{ mappingCompressionText({ ...row, relay_compression: row.route.config.relay_compression }) }}</div>
        </template></vxe-column>
        <vxe-column title="接入状态" width="118"><template #default="{ row }">
          <a-tag v-if="routeStatus(row) === '拒绝接入'" color="red">拒绝接入</a-tag>
          <a-tag v-else :color="row.listening ? 'green' : undefined">{{ routeStatus(row) }}</a-tag>
        </template></vxe-column>
        <vxe-column title="健康检查" width="135"><template #default="{ row }">
          <a-space direction="vertical" :size="0" align="start">
            <Tooltip :title="healthDetails(row.health)">
              <a-tag :color="healthLabel(row.health.status).color">{{ healthLabel(row.health.status).title }}</a-tag>
            </Tooltip>
            <a-button type="link" size="small" class="backend-link"
              :aria-label="`查看 ${row.route.config.label} 的后端状态`" @click="healthRouteId = row.route.id">
              {{ 1 + (row.route.config.backends?.length ?? 0) }} 个后端
            </a-button>
          </a-space>
        </template></vxe-column>
        <vxe-column title="实时连接" width="100" field="metrics.active" />
        <vxe-column title="安全组" min-width="128"><template #default="{ row }">{{ groupLabels.get(row.security_group_id) ?? '未绑定' }}</template></vxe-column>
        <vxe-column title="操作" :width="canConfigure ? 258 : 115"><template #default="{ row }">
          <a-button v-if="canConfigure" type="link" size="small" :disabled="busy" @click="show('route', row)">编辑</a-button>
          <a-button v-if="canConfigure" type="link" size="small" :disabled="busy" @click="show('group', row)">安全组</a-button>
          <a-button v-if="canConfigure" danger type="link" size="small" :disabled="busy" @click="deleteRoute(row)">删除</a-button>
          <a-button v-if="workspace.can('page.configurationHistory')" type="link" size="small" @click="emit('history', { kind: 'public_route', resource: row.route.id })">配置记录</a-button>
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
          {{ devicesById.get(row.provider)?.label ?? row.provider }}
        </template></vxe-column>
        <vxe-column title="目标地址" min-width="140" class-name="wrap-table-cell"><template #default="{ row }">
          <code class="mono">{{ row.target }}</code>
        </template></vxe-column>
        <vxe-column title="设备状态" width="90"><template #default="{ row }">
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
      :domains="mine" :devices="devices" :endpoints="endpoints" :busy="busy" :error="formError"
      @close="editor = undefined" @save="saveRoute" @domains="emit('domains')" />
    <a-modal :open="canConfigure && editor === 'group'" title="绑定安全组" :confirm-loading="busy" :closable="!busy"
      :mask-closable="false" :keyboard="!busy" :ok-text="unbindingGroup ? '解除绑定' : '保存'"
      :ok-button-props="{ disabled: !groupChanged, danger: unbindingGroup }" :cancel-button-props="{ disabled: busy }"
      @ok="saveGroup" @cancel="!busy && (editor = undefined)">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form layout="vertical" @submit.prevent="saveGroup">
        <a-form-item label="公网路由">{{ current?.route.config.label }}</a-form-item>
        <a-form-item label="安全组" html-for="public-group">
          <a-select id="public-group" v-model:value="selectedGroup" :options="groupOptions" :disabled="busy || !current" />
        </a-form-item>
        <a-alert v-if="unbindingGroup" message="此公网路由将移除该组的来源限制，可能扩大可访问范围。" type="warning" show-icon />
      </a-form>
    </a-modal>
  </section>
</template>

<style scoped>
.public-ingress { display: grid; gap: 16px; }
.listener-panel { border: 1px solid var(--console-border); border-radius: 8px; background: var(--console-surface); padding: 12px; }
.listener-panel summary { cursor: pointer; font-weight: 600; }
.listener-panel summary span { margin-inline-start: 8px; color: var(--console-muted); font-weight: 400; }
.listeners { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
.listener-panel[open] .listeners { margin-block-start: 12px; }
.listener { display: grid; justify-items: start; gap: 6px; padding: 12px; background: var(--console-surface); border: 1px solid var(--console-border); border-radius: 8px; overflow-wrap: anywhere; }
.toolbar { display: flex; gap: 12px; align-items: center; justify-content: space-between; flex-wrap: wrap; margin: 0 0 12px; }
.toolbar h2 { font-size: 16px; margin: 0; }
.table-panel { min-width: 0; }
.table-panel .ant-alert { margin-bottom: 12px; }
.mono { font-family: ui-monospace, monospace; }
.backend-link { padding-inline: 0; }
.health-detail { color: var(--console-muted); white-space: normal; }
</style>
