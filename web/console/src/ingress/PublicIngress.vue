<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Modal, message } from 'ant-design-vue'
import type { Account, Device } from '../api'
import { getSecurity, type SecurityGroup } from './api'
import PublicRouteEditor from './PublicRouteEditor.vue'
import {
  bindPublicGroup, getPublicDomains, getPublicRoutes, removePublicDomain, removePublicRoute,
  savePublicDomain, savePublicRoute, type PublicDomain, type PublicEndpoints, type PublicHealth, type PublicRouteConfig,
  type PublicRouteInfo,
} from './public-api'

const props = defineProps<{ account: Account; accounts: Account[]; devices: Device[]; canConfigure: boolean }>()
const domains = ref<PublicDomain[]>([])
const routes = ref<PublicRouteInfo[]>([])
const groups = ref<SecurityGroup[]>([])
const endpoints = ref<PublicEndpoints>({ http: null, https: null, tcpmux: null, https_terminate: null })
const busy = ref(false)
const pageError = ref('')
const formError = ref('')
const filter = ref('')
const editor = ref<'route' | 'domain' | 'group'>()
const current = ref<PublicRouteInfo>()
const domainHost = ref('')
const domainOwner = ref('')
const selectedGroup = ref('')
const isAdmin = computed(() => props.account.role === 'admin')
const mine = computed(() => domains.value.filter(item => item.owner === props.account.username).map(item => item.host))
const canCreateRoute = computed(() => mine.value.length > 0 && props.devices.some(item => item.role === 'provider'))
const groupLabels = computed(() => new Map(groups.value.map(group => [
  group.id, group.enabled ? group.name : `${group.name}（已停用）`,
])))
const owners = computed(() => [...new Set([props.account.username, ...props.accounts.map(item => item.username)])]
  .map(username => ({ label: username, value: username })))
const matching = computed(() => {
  const text = filter.value.trim().toLowerCase()
  return routes.value.filter(({ route: { config } }) => [config.label, config.host, config.kind, config.target]
    .some(value => value.toLowerCase().includes(text)))
})
const listeners = computed(() => [
  { name: 'HTTP', address: endpoints.value.http },
  { name: 'HTTPS 透传', address: endpoints.value.https },
  { name: 'HTTPS 终止', address: endpoints.value.https_terminate },
  { name: 'TCPMUX', address: endpoints.value.tcpmux },
])
const groupOptions = computed(() => [
  { value: '', label: '无安全组' },
  ...Array.from(groupLabels.value, ([value, label]) => ({ value, label })),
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

function healthLabel(state: PublicHealth['status']) {
  return healthLabels[state]
}

function healthDetails(health: PublicHealth) {
  if (health.checked_at_ms == null) return undefined
  const details = [`最近检查 ${dateTime.format(health.checked_at_ms)}`]
  if (health.reason) details.push(healthReasons[health.reason], `连续失败 ${health.consecutive_failures} 次`)
  if (health.http_status != null) details.push(`HTTP ${health.http_status}`)
  return details.join(' · ')
}

async function refresh() {
  const [updatedDomains, snapshot, security] = await Promise.all([getPublicDomains(), getPublicRoutes(), getSecurity()])
  domains.value = updatedDomains
  routes.value = snapshot.routes
  endpoints.value = snapshot.endpoints
  groups.value = security.groups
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
  formError.value = ''
  current.value = row
  if (kind === 'domain') {
    domainHost.value = ''
    domainOwner.value = props.account.username
  }
  if (kind === 'group') selectedGroup.value = row?.security_group_id ?? ''
  editor.value = kind
}

function saveRoute(config: PublicRouteConfig, password?: string) {
  void run(async () => {
    await savePublicRoute(config, password, current.value?.route)
    editor.value = undefined
    message.success('已保存公网路由')
    await refresh()
  }, true)
}

function saveDomain() {
  void run(async () => {
    const host = domainHost.value.trim()
    if (!host || !domainOwner.value) throw new Error('请填写域名和使用账号')
    await savePublicDomain(host, domainOwner.value)
    editor.value = undefined
    message.success('已分配域名')
    await refresh()
  }, true)
}

function saveGroup() {
  const id = current.value?.route.id
  if (!id) return
  void run(async () => {
    await bindPublicGroup(id, selectedGroup.value || null)
    editor.value = undefined
    message.success('已更新安全组')
    await refresh()
  }, true)
}

function confirmDelete(title: string, detail: string, remove: () => Promise<unknown>) {
  Modal.confirm({
    title, content: detail, okText: '删除', cancelText: '取消', okType: 'danger',
    onOk: () => run(async () => {
      await remove()
      message.success('已删除')
      await refresh()
    }),
  })
}

function deleteRoute(row: PublicRouteInfo) {
  confirmDelete(`删除 ${row.route.config.label}？`, '删除后将关闭存量连接。', () => removePublicRoute(row.route.id))
}

function deleteDomain(row: PublicDomain) {
  confirmDelete(`取消 ${row.host} 的域名授权？`, '请先删除此域名关联的所有路由。', () => removePublicDomain(row.host))
}

onMounted(() => void run(refresh))
</script>

<template>
  <section class="public-ingress">
    <a-alert v-if="pageError" type="error" show-icon :message="pageError" />
    <div class="listeners" aria-label="公网业务监听">
      <div v-for="listener in listeners" :key="listener.name" class="listener">
        <strong>{{ listener.name }}</strong>
        <span v-if="listener.address" class="mono">{{ listener.address }}</span>
        <a-tag v-else>未启用</a-tag>
      </div>
    </div>
    <section class="table-panel">
      <div class="toolbar">
        <h2>公网路由</h2>
        <a-space wrap>
          <a-input v-model:value="filter" aria-label="筛选公网路由" placeholder="搜索名称、域名或目标" allow-clear />
          <a-button :loading="busy" @click="run(refresh)">刷新</a-button>
          <a-button v-if="canConfigure" type="primary" :disabled="busy || !canCreateRoute" @click="show('route')">新建路由</a-button>
        </a-space>
      </div>
      <a-alert v-if="canConfigure && !canCreateRoute" message="创建公网路由前，请为当前账号分配域名并注册提供端。"
        type="info" show-icon />
      <vxe-table :data="matching" :loading="busy" stripe empty-text="没有符合条件的公网路由">
        <vxe-column title="名称" min-width="140"><template #default="{ row }">{{ row.route.config.label }}</template></vxe-column>
        <vxe-column title="域名与路径" min-width="210"><template #default="{ row }">
          <span class="mono">{{ row.route.config.host }}{{ row.route.config.kind === 'http' ? row.route.config.path : '' }}</span>
          <a-tag v-if="row.route.requires_password">Basic</a-tag>
        </template></vxe-column>
        <vxe-column title="协议" width="102"><template #default="{ row }">{{ row.route.config.kind.toUpperCase() }}</template></vxe-column>
        <vxe-column title="接入状态" width="118"><template #default="{ row }">
          <a-tag :color="row.listening ? 'green' : undefined">{{ row.listening ? '监听就绪' : row.route.config.enabled ? '未监听' : '已停用' }}</a-tag>
        </template></vxe-column>
        <vxe-column title="健康检查" width="126"><template #default="{ row }">
          <a-tooltip :title="healthDetails(row.health)">
            <a-tag :color="healthLabel(row.health.status).color">{{ healthLabel(row.health.status).title }}</a-tag>
          </a-tooltip>
        </template></vxe-column>
        <vxe-column title="实时连接" width="100" field="metrics.active" />
        <vxe-column title="安全组" min-width="128"><template #default="{ row }">{{ groupLabels.get(row.security_group_id) ?? '未绑定' }}</template></vxe-column>
        <vxe-column v-if="canConfigure" title="操作" width="205"><template #default="{ row }">
          <a-button type="link" size="small" :disabled="busy" @click="show('route', row)">编辑</a-button>
          <a-button type="link" size="small" :disabled="busy" @click="show('group', row)">安全组</a-button>
          <a-button danger type="link" size="small" :disabled="busy" @click="deleteRoute(row)">删除</a-button>
        </template></vxe-column>
      </vxe-table>
    </section>
    <section class="table-panel">
      <div class="toolbar">
        <h2>域名授权</h2>
        <a-button v-if="isAdmin" :disabled="busy" @click="show('domain')">分配域名</a-button>
      </div>
      <vxe-table :data="domains" stripe max-height="420" empty-text="尚未分配公网域名">
        <vxe-column title="域名" field="host" min-width="230" />
        <vxe-column title="使用账号" field="owner" width="170" />
        <vxe-column v-if="isAdmin" title="操作" width="105"><template #default="{ row }">
          <a-button danger type="link" size="small" :disabled="busy" @click="deleteDomain(row)">删除</a-button>
        </template></vxe-column>
      </vxe-table>
    </section>
    <PublicRouteEditor v-if="editor === 'route'" :key="current?.route.id ?? 'new'" :route="current?.route"
      :domains="mine" :devices="devices" :endpoints="endpoints" :busy="busy" :error="formError"
      @close="editor = undefined" @save="saveRoute" />
    <a-modal :open="editor === 'domain'" title="分配域名" :confirm-loading="busy" :closable="!busy"
      :mask-closable="false" :keyboard="!busy" ok-text="分配" @ok="saveDomain" @cancel="!busy && (editor = undefined)">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form layout="vertical" @submit.prevent="saveDomain">
        <a-form-item label="公网域名" html-for="authorize-public-host" required>
          <a-input id="authorize-public-host" v-model:value="domainHost" placeholder="app.example.net 或 *.example.net" />
        </a-form-item>
        <a-form-item label="使用账号" html-for="authorize-public-owner" required>
          <a-select id="authorize-public-owner" v-model:value="domainOwner" :options="owners" />
        </a-form-item>
      </a-form>
    </a-modal>
    <a-modal :open="editor === 'group'" title="绑定安全组" :confirm-loading="busy" :closable="!busy"
      :mask-closable="false" :keyboard="!busy" ok-text="保存" @ok="saveGroup" @cancel="!busy && (editor = undefined)">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form layout="vertical" @submit.prevent="saveGroup">
        <a-form-item label="公网路由">{{ current?.route.config.label }}</a-form-item>
        <a-form-item label="安全组" html-for="public-group">
          <a-select id="public-group" v-model:value="selectedGroup" :options="groupOptions" />
        </a-form-item>
      </a-form>
    </a-modal>
  </section>
</template>

<style scoped>
.public-ingress { display: grid; gap: 16px; }
.listeners { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; }
.listener { display: grid; justify-items: start; gap: 6px; padding: 12px; background: #fff; border: 1px solid #e5eaf0; border-radius: 8px; overflow-wrap: anywhere; }
.toolbar { display: flex; gap: 12px; align-items: center; justify-content: space-between; flex-wrap: wrap; margin: 0 0 12px; }
.toolbar h2 { font-size: 16px; margin: 0; }
.table-panel { min-width: 0; }
.table-panel .ant-alert { margin-bottom: 12px; }
.mono { font-family: ui-monospace, monospace; }
</style>
