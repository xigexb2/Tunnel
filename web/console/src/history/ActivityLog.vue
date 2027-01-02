<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListCursorPagination from '../lists/ListCursorPagination.vue'
import { listPageSizes } from '../lists/useListPage'
import { byteDisplayUnit, byteParts, formatDuration } from '../display/quantities'
import { ApiError } from '../api'
import { getEndpoints } from '../endpoints/api'
import { linkKinds } from '../operations/active-links/presentation'
import {
  activityDateTime, loadActivity, type ActivityPage, type ActivityQuery, type ActivityRow,
  type ActivitySecurityAction, type ActivityStatus,
} from './activity-api'

const initialSecurityGroupId = new URL(window.location.href).searchParams.get('security_group_id') ?? undefined
const filters = reactive({
  sourceIp: '', cidr: '', from: '', until: '',
  securityAction: undefined as ActivitySecurityAction | undefined,
  status: undefined as ActivityStatus | undefined, mappingPath: '', endpointId: new URL(window.location.href).searchParams.get('endpoint_id') ?? undefined,
  routeMode: undefined as ActivityQuery['route_mode'],
})
const actions = [
  { label: '全部动作', value: undefined }, { label: '放行', value: 'allow' }, { label: '拦截', value: 'deny' },
]
const statuses = [
  { label: '全部状态', value: undefined }, { label: '连接中', value: 'connecting' },
  { label: '已建立', value: 'connected' }, { label: '已关闭', value: 'closed' },
  { label: '已拦截', value: 'blocked' }, { label: '失败', value: 'failed' },
]
const routeModes = [
  { label: '全部 Endpoint 路径', value: undefined },
  { label: '客户端直连 Endpoint', value: 'endpoint_direct' },
  { label: 'Server 中继 Endpoint', value: 'server_relay' },
  { label: '路径未上报', value: 'unreported' },
]
const page = ref<ActivityPage>()
const displayed = ref<ActivityRow>()
const active = ref<ActivityQuery>()
const pageIndex = ref(0)
const pageSize = ref<number>(listPageSizes[0])
const loading = ref(false)
const error = ref('')
const lifetime = new AbortController()
const endpointOptions = ref<{ label: string; value: string }[]>([])
const rows = computed(() => page.value?.rows ?? [])
const title = computed(() => initialSecurityGroupId ? '安全组连接活动' : '连接活动日志')

function epochStart(value: string) {
  if (!value) return undefined
  const result = Date.parse(value + 'T00:00:00+08:00')
  return Number.isFinite(result) ? result : undefined
}
function epochEnd(value: string) {
  const start = epochStart(value)
  return start == null ? undefined : start + 86_400_000
}
function query(): ActivityQuery {
  return {
    page_size: pageSize.value,
    source_ip: filters.sourceIp.trim() || undefined,
    cidr: filters.cidr.trim() || undefined,
    from: epochStart(filters.from), until: epochEnd(filters.until),
    security_action: filters.securityAction, status: filters.status,
    mapping_path: filters.mappingPath.trim() || undefined,
    endpoint_id: filters.endpointId?.trim() || undefined,
    route_mode: filters.routeMode,
    security_group_id: initialSecurityGroupId,
  }
}
function display(value: string | number | null | undefined) {
  return value == null || value === '' ? '—' : String(value)
}
function traffic(value: string | null | undefined) {
  if (!value) return '0 B'
  const parsed = BigInt(value)
  const { value: amount, unit } = byteParts(parsed, byteDisplayUnit(parsed))
  return amount + ' ' + unit
}
function actionLabel(value: ActivitySecurityAction | null | undefined) {
  return value === 'allow' ? '放行' : value === 'deny' ? '拦截' : '—'
}
function statusLabel(value: ActivityStatus) {
  return statuses.find(item => item.value === value)?.label ?? value
}
function routeModeLabel(value: ActivityRow['route_mode'], endpointId?: string | null) {
  if (!endpointId) return '服务器入口'
  return value === 'endpoint_direct' ? '客户端直连 Endpoint'
    : value === 'server_relay' ? 'Server 中继 Endpoint' : '路径未上报'
}
function mappingLabel(row: ActivityRow) {
  return row.mapping_label || '未命名业务'
}

// 活动记录中的业务类型与承载协议分开显示，避免将经 QUIC 直连的 UDP 标成 QUIC 业务。
const kindLabels = new Map(linkKinds.map(kind => [kind.value.replaceAll('_', ''), kind.label]))
function protocolLabel(row: ActivityRow) {
  const key = row.mapping_kind?.toLowerCase().replaceAll('_', '')
  const kind = key && (kindLabels.get(key) ?? row.mapping_kind)
  const transport = row.transport?.toUpperCase()
  return [kind, transport && `${transport} 传输`].filter(Boolean).join(' · ') || '—'
}

async function load(target = 0, submitted = query()) {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    const result = await loadActivity({ ...submitted, page: target + 1 }, lifetime.signal)
    page.value = result
    active.value = submitted
    pageIndex.value = target
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '连接活动查询失败，请稍后重试'
  } finally {
    loading.value = false
  }
}
function search() { void load(0, query()) }
function refresh() { void load(pageIndex.value, active.value ?? query()) }
function move(direction: -1 | 1) {
  const target = pageIndex.value + direction
  if (target < 0 || !active.value) return
  if (direction < 0) return void load(target, active.value)
  if (page.value?.has_more) void load(target, active.value)
}
function resize(size: number) {
  pageSize.value = size
  void load(0, query())
}
function reset() {
  Object.assign(filters, { sourceIp: '', cidr: '', from: '', until: '', securityAction: undefined, status: undefined, mappingPath: '', endpointId: undefined, routeMode: undefined })
  search()
}
onMounted(() => {
  void load()
  void getEndpoints(lifetime.signal).then(response => {
    endpointOptions.value = response.endpoints.map(endpoint => ({
      label: `${endpoint.name}（${endpoint.address}，${endpoint.status === 'online' ? '在线' : '离线'}）`, value: endpoint.id,
    }))
  }).catch(() => undefined)
})
onUnmounted(() => lifetime.abort())
</script>

<template>
  <section class="table-panel activity-page" :aria-busy="loading">
    <div class="section-bar"><h2>{{ title }}</h2><a-button :loading="loading" @click="refresh">刷新</a-button></div>
    <a-alert v-if="error" :message="error" type="error" show-icon closable @close="error = ''" />
    <a-form class="filters" layout="vertical" :model="filters" @finish="search">
      <a-form-item label="来源 IP"><a-input v-model:value="filters.sourceIp" placeholder="例如 192.0.2.10" allow-clear /></a-form-item>
      <a-form-item label="IP 网段"><a-input v-model:value="filters.cidr" placeholder="例如 192.168.0.0/16" allow-clear /></a-form-item>
      <a-form-item label="开始日期"><a-input v-model:value="filters.from" type="date" /></a-form-item>
      <a-form-item label="结束日期"><a-input v-model:value="filters.until" type="date" /></a-form-item>
      <a-form-item label="安全动作"><a-select v-model:value="filters.securityAction" :options="actions" allow-clear /></a-form-item>
      <a-form-item label="连接状态"><a-select v-model:value="filters.status" :options="statuses" allow-clear /></a-form-item>
      <a-form-item label="映射路径"><a-input v-model:value="filters.mappingPath" placeholder="/业务路径" allow-clear /></a-form-item>
      <a-form-item label="入口 Endpoint"><a-select v-model:value="filters.endpointId" :options="endpointOptions" placeholder="全部入口" allow-clear show-search option-filter-prop="label" /></a-form-item>
      <a-form-item label="Endpoint 路径"><a-select v-model:value="filters.routeMode" :options="routeModes" placeholder="全部路径" allow-clear /></a-form-item>
      <div class="buttons"><a-button type="primary" html-type="submit" :loading="loading">查询</a-button><a-button :disabled="loading" @click="reset">重置</a-button></div>
    </a-form>
    <business-table :data="rows" :loading="loading" stripe :row-config="{ keyField: 'id' }" empty-text="暂无连接活动日志" custom-selection>
      <vxe-column title="发起时间" min-width="168"><template #default="{ row }">{{ activityDateTime(row.started_at) }}</template></vxe-column>
      <vxe-column title="来源" min-width="156" class-name="wrap-table-cell"><template #default="{ row }"><div>{{ row.source_ip }}<span v-if="row.source_port">:{{ row.source_port }}</span></div><div class="muted">{{ display(row.ip_country) }} · {{ display(row.ip_isp) }}</div></template></vxe-column>
      <vxe-column title="穿透业务" min-width="188" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div>{{ mappingLabel(row) }}</div>
          <div class="muted">{{ protocolLabel(row) }}</div>
          <div v-if="row.target" class="muted">{{ row.target }}</div>
        </template>
      </vxe-column>
      <vxe-column title="入口端点" min-width="140" class-name="wrap-table-cell"><template #default="{ row }"><div>{{ row.endpoint_label || (row.endpoint_id ? row.endpoint_id : '服务器入口') }}</div><div class="muted">{{ row.endpoint_path || (row.endpoint_id ? '未上报入口地址' : '—') }}</div></template></vxe-column>
      <vxe-column title="客户端路径" min-width="150" class-name="wrap-table-cell"><template #default="{ row }"><div>{{ row.provider_label || row.provider || '—' }} → {{ row.visitor_label || row.visitor || '—' }}</div><div class="muted">{{ routeModeLabel(row.route_mode, row.endpoint_id) }}</div></template></vxe-column>
      <vxe-column title="安全组" min-width="112"><template #default="{ row }"><a-tag :color="row.security_action === 'deny' ? 'red' : 'green'">{{ actionLabel(row.security_action) }}</a-tag><div class="muted">{{ display(row.security_group_name) }}</div></template></vxe-column>
      <vxe-column title="状态" min-width="100"><template #default="{ row }">{{ statusLabel(row.status) }}</template></vxe-column>
      <vxe-column title="持续时间" min-width="110"><template #default="{ row }">{{ row.duration_ms == null ? '—' : formatDuration(row.duration_ms) }}</template></vxe-column>
      <vxe-column title="传输量" min-width="126"><template #default="{ row }">{{ traffic(row.bytes_up) }} / {{ traffic(row.bytes_down) }}</template></vxe-column>
      <vxe-column title="操作" width="72"><template #default="{ row }"><a-button type="link" size="small" @click="displayed = row">详情</a-button></template></vxe-column>
    </business-table>
    <ListCursorPagination :page="pageIndex + 1" :page-size="pageSize" :count="rows.length" :has-next="Boolean(page?.has_more)" :disabled="loading" @move="move" @resize="resize" />
    <BusinessDrawer v-if="displayed" modal title="连接活动详情" @close="displayed = undefined">
      <template #summary><a-descriptions :column="1" size="small"><a-descriptions-item label="来源">{{ displayed.source_ip }}<span v-if="displayed.source_port">:{{ displayed.source_port }}</span></a-descriptions-item><a-descriptions-item label="状态"><a-tag :color="displayed.security_action === 'deny' ? 'red' : 'green'">{{ actionLabel(displayed.security_action) }} · {{ statusLabel(displayed.status) }}</a-tag></a-descriptions-item><a-descriptions-item label="穿透业务">{{ mappingLabel(displayed) }}</a-descriptions-item></a-descriptions></template>
      <a-descriptions :column="1" bordered size="small">
        <a-descriptions-item label="活动 ID"><code>{{ displayed.id }}</code></a-descriptions-item>
        <a-descriptions-item label="来源 IP 归属">{{ display(displayed.ip_country) }} / {{ display(displayed.ip_region) }} / {{ display(displayed.ip_isp) }} / {{ display(displayed.ip_asn) }}</a-descriptions-item>
        <a-descriptions-item label="提供端 / 访问端">{{ display(displayed.provider_label || displayed.provider) }} / {{ display(displayed.visitor_label || displayed.visitor) }}</a-descriptions-item>
        <a-descriptions-item label="入口端点">{{ displayed.endpoint_label || displayed.endpoint_id || '服务器入口' }}<span v-if="displayed.endpoint_path"> · {{ displayed.endpoint_path }}</span></a-descriptions-item>
        <a-descriptions-item label="客户端路径">{{ displayed.provider_label || displayed.provider || '—' }} → {{ displayed.visitor_label || displayed.visitor || '—' }} · {{ routeModeLabel(displayed.route_mode, displayed.endpoint_id) }}</a-descriptions-item>
        <a-descriptions-item label="业务类型与传输">{{ protocolLabel(displayed) }}</a-descriptions-item>
        <a-descriptions-item label="目标">{{ display(displayed.target) }}</a-descriptions-item>
        <a-descriptions-item label="安全组规则">{{ display(displayed.security_rule_cidr) }} · {{ actionLabel(displayed.security_rule_action) }} · {{ display(displayed.security_protocol) }}<span v-if="displayed.security_port_start"> · 端口 {{ displayed.security_port_start }}<template v-if="displayed.security_port_end && displayed.security_port_end !== displayed.security_port_start">-{{ displayed.security_port_end }}</template></span><span v-if="displayed.security_rule_index != null"> · 第 {{ displayed.security_rule_index + 1 }} 条</span></a-descriptions-item>
        <a-descriptions-item label="发起时间">{{ activityDateTime(displayed.started_at) }}</a-descriptions-item>
        <a-descriptions-item label="建立时间">{{ activityDateTime(displayed.established_at) }}</a-descriptions-item>
        <a-descriptions-item label="断开时间">{{ activityDateTime(displayed.disconnected_at) }}</a-descriptions-item>
        <a-descriptions-item label="持续时间">{{ displayed.duration_ms == null ? '—' : formatDuration(displayed.duration_ms) }}</a-descriptions-item>
        <a-descriptions-item label="上行 / 下行">{{ traffic(displayed.bytes_up) }} / {{ traffic(displayed.bytes_down) }}</a-descriptions-item>
        <a-descriptions-item label="断开原因">{{ display(displayed.close_reason) }}</a-descriptions-item>
      </a-descriptions>
    </BusinessDrawer>
  </section>
</template>

<style scoped>
.activity-page { display: grid; gap: 12px; }
.section-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.section-bar h2 { margin: 0; font-size: 16px; }
.filters { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 160px), 1fr)); gap: 0 12px; align-items: end; }
.filters > * { min-inline-size: 0; }
.buttons { display: flex; flex-wrap: wrap; gap: 8px; margin-block-end: 24px; }
.muted { color: var(--console-muted); font-size: 12px; margin-block-start: 3px; }
.ant-alert { margin-block-end: 12px; }
</style>
