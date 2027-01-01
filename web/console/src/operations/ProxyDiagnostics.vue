<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { ApiError, type Client } from '../api'
import { formatBytes, formatCount, formatLatency } from '../display/quantities'
import { loadDiagnostics, type EndpointDiagnostic, type P2pProbeStage, type ProxyDiagnostic } from './api'
import { describeRate, type DirectionRates, type ByteRate } from './bandwidth-fields'
import LinkDiagnostics from './LinkDiagnostics.vue'
import { relayLabels } from './mapping-fields'

type Connections = Partial<Record<'connection_ingress' | 'connection_egress', ByteRate | null>>
type DiagnosticWithLimits = ProxyDiagnostic & { bandwidth?: { supported: boolean; limits: DirectionRates & Connections } }

const props = defineProps<{ devices: Client[]; canConfigure: boolean }>()
const rows = ref<DiagnosticWithLimits[]>()
const endpointRows = ref<EndpointDiagnostic[]>([])
const filter = ref('')
const ingress = ref<'all' | 'native' | 'visitor'>('all')
const status = ref<'all' | 'attention' | 'active' | 'disabled'>('all')
const busy = ref(false)
const error = ref('')
const checked = ref<number>()
const detailPath = ref<string>()
const detail = computed(() => rows.value?.find(row => row.path === detailPath.value))
const devices = computed(() => new Map(props.devices.map(device => [device.id, device])))
const checkedTime = computed(() => checked.value && new Date(checked.value).toLocaleTimeString('zh-CN'))
const provider = computed(() => detail.value && devices.value.get(detail.value.provider))
const relaySupport = computed(() => provider.value?.relay_protocols?.map(protocol => relayLabels[protocol]).join('、'))
const bandwidth = computed(() => detail.value?.bandwidth)
let disposed = false

const ingressOptions = [
  { label: '所有入口', value: 'all' },
  { label: '原生端口', value: 'native' },
  { label: '访问端业务 WSS', value: 'visitor' },
]
const statusOptions = [
  { label: '所有状态', value: 'all' },
  { label: '待排查', value: 'attention' },
  { label: '有活跃会话', value: 'active' },
  { label: '已停用', value: 'disabled' },
]
const states: Record<string, { label: string; color: string; next: string }> = {
  disabled: { label: '已停用', color: 'default', next: '在穿透映射中启用该映射后刷新。' },
  listen_unavailable: {
    label: '监听未就绪', color: 'red',
    next: '在穿透映射中检查监听状态，并确认原生入口已开启、端口已分配且未被专用入口或其他进程占用。',
  },
  provider_offline: {
    label: '提供端离线', color: 'orange',
    next: '检查提供端进程、控制入口地址和设备证书。提供端配置中的控制入口与工作中继入口分别使用各自的地址。',
  },
  provider_unsupported: {
    label: '提供端能力不足', color: 'orange',
    next: '检查提供端控制连接是否支持 UDP 多报文会话。',
  },
  visitor_required: {
    label: '缺少访问授权', color: 'orange',
    next: '在映射详情的「访问授权」中启用对应设备，并检查客户端配置是否已生效。',
  },
  active: {
    label: '正在转发', color: 'green',
    next: '可在连接统计中查看中继与 XTCP 直连各自的活跃会话。',
  },
  past_failures: {
    label: '曾有建连失败', color: 'orange',
    next: '检查提供端目标许可列表、目标服务监听和工作中继入口，并查看提供端日志定位该次失败。',
  },
  ready: {
    label: '入口就绪', color: 'green',
    next: '从实际访问网络连接该业务入口，确认外部端口发布、访问授权和内网服务。',
  },
}
const endpointStates: Record<string, { label: string; color: string }> = {
  online: { label: '在线', color: 'green' },
  offline: { label: '离线', color: 'orange' },
  disabled: { label: '已停用', color: 'default' },
  missing: { label: '登记缺失', color: 'red' },
}
const diagnosticState = (state: string) => Object.hasOwn(states, state) ? states[state] : undefined
const endpointState = (state: string) => Object.hasOwn(endpointStates, state) ? endpointStates[state] : undefined
function endpointRouteNames(endpoint: EndpointDiagnostic) {
  return endpoint.routes.map(route => route.label || route.host).join('、')
}
const p2pFailures: Record<string, string> = {
  capacity: '直连并发达到上限',
  visitor_control: '访问端控制连接或直连凭据不可用',
  provider_control: '提供端未接受直连，请检查在线状态与直连能力',
  probe_signal: '服务端未发送 UDP 探测指令',
  udp_probe: 'UDP 探测未完成，请检查探测端口与两端出口',
  candidate_address: '服务端无法为两端选出独立的同族地址',
  peer_handshake: '探测已完成，两端未确认直连就绪，请检查 NAT 与提供端日志',
  lease_authorization: '直连租约授权失败，请检查设备证书与控制连接',
  commit_signal: '直连提交或访问端确认失败',
}
const p2pFailureDetails: Record<string, string> = {
  same_endpoint: '两端候选地址和端口相同，请检查 NAT 映射',
  address_family_mismatch: '两端候选地址的 IP 族不同，请检查探测入口与两端出口',
}
const p2pProbeStages: Record<P2pProbeStage, string> = {
  request_missing: '未观察到有效探测请求',
  challenge_unconfirmed: '已收到探测请求，未确认回程挑战',
  confirmed: '已确认与探测入口双向可达',
}
const p2pPaths = { direct: 'QUIC 直连', relay: '中继转发' }

function p2pFailureText(p2p: NonNullable<ProxyDiagnostic['p2p']>) {
  const detail = p2p.last_failure_detail && p2pFailureDetails[p2p.last_failure_detail]
  return detail || p2pFailures[p2p.last_failure ?? ''] || '未知阶段'
}

function entry(row: ProxyDiagnostic) {
  return row.port == null ? row.path : `${row.protocol.toUpperCase()}/${row.port}`
}

function attention(row: ProxyDiagnostic) {
  const fallback = row.state !== 'disabled' && row.p2p?.last_path === 'relay'
  return fallback || !['disabled', 'active', 'ready'].includes(row.state)
}

const { page, pageSize, total, visibleRows, setPage } = useListPage(
  () => (rows.value ?? []).filter(row => {
    if (ingress.value === 'native' && row.port == null) return false
    if (ingress.value === 'visitor' && row.port != null) return false
    if (status.value === 'attention' && !attention(row)) return false
    if (status.value === 'active' && !row.active && !row.p2p?.active) return false
    if (status.value === 'disabled' && row.state !== 'disabled') return false
    return matchesKeyword(filter.value, row.path, row.label, row.target, row.protocol, row.state, diagnosticState(row.state)?.label, row.provider,
      row.port?.toString(), devices.value.get(row.provider)?.label)
  }), () => [filter.value, ingress.value, status.value])
const filtered = computed(() => filter.value.trim() || ingress.value !== 'all' || status.value !== 'all')
const countAttention = computed(() => rows.value?.filter(attention).length ?? 0)
const emptyText = computed(() => error.value ? '诊断暂不可用，请刷新重试'
  : !rows.value ? '正在加载诊断'
    : filtered.value ? '没有符合筛选条件的映射' : '创建原生端口或 WSS 映射后可查看诊断')

function clearFilters() {
  filter.value = ''
  ingress.value = 'all'
  status.value = 'all'
}

async function refresh() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const result = await loadDiagnostics()
    if (disposed) return
    rows.value = result.mappings
    endpointRows.value = result.endpoints
    checked.value = Date.now()
    if (detailPath.value && !detail.value) detailPath.value = undefined
  } catch (reason) {
    if (disposed) return
    if (reason instanceof ApiError && [401, 403].includes(reason.status)) {
      rows.value = undefined
      checked.value = undefined
      detailPath.value = undefined
      error.value = reason.status === 401 ? '登录已过期，请重新登录以查看诊断。' : '当前账号无权查看代理诊断。'
    } else {
      error.value = reason instanceof Error ? reason.message : '获取诊断失败'
    }
  } finally {
    if (!disposed) busy.value = false
  }
}

onMounted(refresh)
onUnmounted(() => { disposed = true })
</script>

<template>
  <section class="table-panel diagnostics-panel" aria-label="代理诊断" :aria-busy="busy">
    <div class="diagnostics-tools">
      <a-input-search v-model:value="filter" aria-label="筛选诊断" placeholder="搜索名称、路径、端口或目标" allow-clear />
      <a-select v-model:value="ingress" aria-label="入口类型" :options="ingressOptions" class="ingress-filter" />
      <a-select v-model:value="status" aria-label="诊断状态" :options="statusOptions" class="status-filter" />
      <a-button :loading="busy" @click="refresh">刷新诊断</a-button>
      <a-button v-if="filtered" type="link" @click="clearFilters">清除筛选</a-button>
    </div>
    <p class="diagnostics-summary" role="status">
      <template v-if="rows">
        {{ filtered ? `匹配 ${total} / ${rows.length} 条` : `${rows.length} 条映射` }}
        · {{ endpointRows.length }} 个入口端点 · {{ countAttention }} 条待排查 · {{ error ? '上次更新' : '更新于' }} {{ checkedTime }}
      </template>
      <template v-else>原生端口和访问端业务 WSS 映射</template>
    </p>
    <a-alert v-if="error" :message="error" :description="rows ? '下方保留上次载入的记录。' : undefined" type="error" show-icon />
    <section v-if="endpointRows.length" class="endpoint-diagnostics" aria-labelledby="endpoint-diagnostics-title">
      <div class="endpoint-heading">
        <div>
          <h3 id="endpoint-diagnostics-title">入口端点诊断</h3>
          <p class="hint">仅显示当前账号公网路由引用的端点。流量未上报时显示“暂无上报”，不会把缺失数据当成零流量。</p>
        </div>
      </div>
      <business-table :data="endpointRows" stripe :row-config="{ keyField: 'id' }">
        <vxe-column title="端点" min-width="170" class-name="wrap-table-cell">
          <template #default="{ row }">
            <div>{{ row.name }}</div>
            <code class="hint">{{ row.address }}</code>
          </template>
        </vxe-column>
        <vxe-column title="连接状态" min-width="120">
          <template #default="{ row }">
            <a-tag :color="endpointState(row.status)?.color">{{ endpointState(row.status)?.label ?? row.status }}</a-tag>
            <div class="hint">{{ row.reason }}</div>
          </template>
        </vxe-column>
        <vxe-column title="监听 / 连接" min-width="120" align="right">
          <template #default="{ row }">{{ formatCount(row.active_listeners) }} / {{ formatCount(row.active_connections) }}</template>
        </vxe-column>
        <vxe-column title="关联公网业务" min-width="170" class-name="wrap-table-cell">
          <template #default="{ row }">
            <span v-if="row.routes.length">{{ endpointRouteNames(row) }}</span>
            <span v-else class="hint">暂无关联业务</span>
          </template>
        </vxe-column>
        <vxe-column title="上行 / 下行" min-width="130" align="right">
          <template #default="{ row }">
            <span v-if="row.traffic_reported">{{ formatBytes(row.bytes_up) }} / {{ formatBytes(row.bytes_down) }}</span>
            <span v-else class="hint">暂无上报</span>
          </template>
        </vxe-column>
      </business-table>
    </section>
    <business-table :data="visibleRows" :loading="busy" stripe :row-config="{ keyField: 'path' }" :empty-text="emptyText" :first-row="((page) - 1) * (pageSize)">
      <vxe-column title="映射 / 业务入口" min-width="175" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div>{{ row.label }}</div>
          <div class="hint"><code>{{ entry(row) }}</code><span v-if="row.port == null"> · {{ row.protocol.toUpperCase() }} / WSS</span></div>
        </template>
      </vxe-column>
      <vxe-column title="提供端 / 内网目标" min-width="172" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div>{{ devices.get(row.provider)?.label ?? row.provider }}</div>
          <code class="hint">{{ row.target }}</code>
        </template>
      </vxe-column>
      <vxe-column title="服务端状态" min-width="140">
        <template #default="{ row }">
          <a-tag :color="diagnosticState(row.state)?.color">{{ diagnosticState(row.state)?.label ?? '未知状态' }}</a-tag>
          <div v-if="row.p2p?.last_path === 'relay'" class="hint">最近一次改走中继</div>
        </template>
      </vxe-column>
      <vxe-column title="活跃会话" min-width="100" align="right">
        <template #default="{ row }">
          {{ formatCount(row.active) }}
          <div v-if="row.p2p" class="hint">直连 {{ formatCount(row.p2p.active) }}</div>
        </template>
      </vxe-column>
      <vxe-column title="操作" width="82" fixed="right">
        <template #default="{ row }"><a-button type="link" :aria-label="`查看 ${row.label} 的诊断详情`" @click="detailPath = row.path">详情</a-button></template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
  </section>

  <a-modal :open="Boolean(detail)" :title="detail ? `${detail.label} · 诊断详情` : '诊断详情'" :footer="null"
    :mask-closable="false" @cancel="detailPath = undefined">
    <template v-if="detail">
      <p v-if="error" class="hint">上次更新于 {{ checkedTime }}</p>
      <a-alert :message="detail.detail" :type="attention(detail) ? 'warning' : 'info'" show-icon />
      <p v-if="diagnosticState(detail.state)" class="next-step">{{ diagnosticState(detail.state)?.next }}</p>
      <a-descriptions :column="1" size="small" bordered>
        <a-descriptions-item label="业务类型">{{ detail.protocol.toUpperCase() }}</a-descriptions-item>
        <a-descriptions-item label="入口">
          <template v-if="detail.port == null">
            访问端业务 WSS · <code>{{ detail.path }}</code>
            <div class="hint">访问服务时，请使用访问者入口地址和此映射路径。</div>
          </template>
          <template v-else><code>{{ entry(detail) }}</code></template>
        </a-descriptions-item>
        <a-descriptions-item label="内网目标">
          {{ devices.get(detail.provider)?.label ?? detail.provider }} · <code>{{ detail.target }}</code>
        </a-descriptions-item>
        <a-descriptions-item label="提供端控制连接">
          <template v-if="provider?.online">
            <div>在线 · 协商协议代次 {{ provider.peer_generation ?? '未上报' }}</div>
            <div v-if="relaySupport">支持的工作中继 {{ relaySupport }}</div>
            <div v-if="provider.default_relay_protocol">默认工作中继 {{ relayLabels[provider.default_relay_protocol] }}</div>
            <div v-if="provider.certificate" class="hint">当前证书指纹 <code>{{ provider.certificate }}</code></div>
          </template>
          <span v-else>{{ provider ? '离线' : '暂无设备状态' }}</span>
        </a-descriptions-item>
        <a-descriptions-item v-if="detail.visitor_count != null" label="启用的访问授权">{{ formatCount(detail.visitor_count) }} 个</a-descriptions-item>
        <a-descriptions-item label="中继 / 转发会话">
          活跃 {{ formatCount(detail.active) }} · 已建立 {{ formatCount(detail.established) }} · 工作连接准备失败 {{ formatCount(detail.failed) }}
          <div class="hint">这些数据统计进入工作连接阶段的请求。证书、映射授权和来源安全组在接入阶段校验。</div>
        </a-descriptions-item>
        <a-descriptions-item v-if="bandwidth?.supported" label="网关转发限速">
          <div>映射共享入向 {{ describeRate(bandwidth.limits.ingress, '未设置映射限速') }}</div>
          <div>映射共享出向 {{ describeRate(bandwidth.limits.egress, '未设置映射限速') }}</div>
          <div v-if="bandwidth.limits.connection_ingress || bandwidth.limits.connection_egress">
            {{ ['udp', 'sudp'].includes(detail.protocol) ? '单来源会话' : '单连接' }}入向
            {{ describeRate(bandwidth.limits.connection_ingress, '继承设备默认值') }} · 出向
            {{ describeRate(bandwidth.limits.connection_egress, '继承设备默认值') }}
          </div>
        </a-descriptions-item>
        <a-descriptions-item v-if="detail.p2p" label="XTCP 直连">
          <div v-if="!detail.p2p.enabled">服务端未启用 UDP 探测，直连请求使用中继。</div>
          <div v-else-if="!detail.p2p.provider_ready">提供端直连能力未就绪，符合条件的请求可使用中继。</div>
          <div v-else>两端都支持直连时会先尝试直连，失败后自动使用中继。</div>
          <div class="hint">活跃 {{ formatCount(detail.p2p.active) }} · 已建立 {{ formatCount(detail.p2p.established) }} · 协商失败 {{ formatCount(detail.p2p.failed) }}</div>
          <div>最近成功路径：{{ detail.p2p.last_path ? p2pPaths[detail.p2p.last_path] : '暂无观测' }}</div>
          <template v-if="detail.p2p.last_failure">
            <div>
              最近协商失败：{{ p2pFailureText(detail.p2p) }}
              <span v-if="detail.p2p.last_failure_ms != null"> · 耗时 {{ formatLatency(detail.p2p.last_failure_ms) }}</span>
            </div>
            <div v-if="detail.p2p.last_failure_probe" class="hint">
              <div>访问端探测：{{ p2pProbeStages[detail.p2p.last_failure_probe.visitor] ?? '未知进度' }}</div>
              <div>提供端探测：{{ p2pProbeStages[detail.p2p.last_failure_probe.provider] ?? '未知进度' }}</div>
            </div>
          </template>
          <div class="hint">中继回退 {{ formatCount(detail.p2p.fallback) }} · 直连转中继 {{ formatCount(detail.p2p.direct_to_relay) }} · 中继转直连 {{ formatCount(detail.p2p.relay_to_direct) }}</div>
          <div v-if="detail.p2p.client_cooldown_relay != null || detail.p2p.client_retry_budget_relay != null" class="hint">
            等待恢复探测期间走中继 {{ formatCount(detail.p2p.client_cooldown_relay) }} · 达到恢复探测上限后走中继 {{ formatCount(detail.p2p.client_retry_budget_relay) }}
          </div>
        </a-descriptions-item>
        <a-descriptions-item label="访问遭拒时">
          <div v-if="detail.port == null">检查访问端证书、业务入口地址、访问端设备授权和来源安全组。</div>
          <div v-else>在「安全组」检查来源 IP 和端口规则。</div>
          <div v-if="['stcp', 'sudp', 'xtcp'].includes(detail.protocol)">确认访问端已加载当前映射的私有访问配置。</div>
        </a-descriptions-item>
      </a-descriptions>
      <LinkDiagnostics :key="detail.path" :path="detail.path" :can-probe="props.canConfigure" />
    </template>
  </a-modal>
</template>

<style scoped>
.diagnostics-tools { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }
.diagnostics-tools :deep(.ant-input-search) { width: min(100%, 21rem); }
.ingress-filter { min-width: 10rem; }
.status-filter { min-width: 8rem; }
.diagnostics-summary { margin: 10px 0 8px; color: var(--console-muted); }
.diagnostics-panel .ant-alert { margin: 8px 0; }
.next-step { margin: 10px 0 12px; }
.endpoint-diagnostics { margin: 14px 0 18px; padding: 14px; border: 1px solid var(--console-border); border-radius: 10px; background: var(--console-surface-muted); }
.endpoint-heading { display: flex; justify-content: space-between; gap: 12px; margin-bottom: 8px; }
.endpoint-heading h3 { margin: 0; font-size: 15px; }
.endpoint-heading p { margin: 4px 0 0; }
:deep(.ant-descriptions-item-content) { overflow-wrap: anywhere; }
</style>
