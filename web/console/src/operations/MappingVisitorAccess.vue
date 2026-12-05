<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { Checkbox, Modal, Switch, message } from 'ant-design-vue'
import type { Client, Mapping } from '../api'
import type { ConfigurationFilters } from '../history/configuration/api'
import { useCompactContent } from '../layout/useCompactContent'
import { listVisitors, removeVisitor, saveVisitor, type VisitorAccess, type VisitorDraft, type XtcpRetry } from './api'
import PrivateGrants from './PrivateGrants.vue'
import { useConsole } from '../store'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'

const props = defineProps<{ canConfigure: boolean; mapping: Mapping; devices: Client[]; mappings: Mapping[] }>()
const consoleState = useConsole()
const compact = useCompactContent()
const canReadHistory = computed(() => consoleState.can('page.configurationHistory'))
const canConfigureTemporary = computed(() => props.canConfigure || consoleState.can('mappings.configure'))
const emit = defineEmits<{ history: [filters: ConfigurationFilters] }>()
const rows = ref<VisitorAccess[]>([])
const listReady = ref(false)
const filter = ref('')
const status = ref<string>()
const statuses = ['已授权', '授权已停用'].map(value => ({ value, label: value }))
const statusLabel = (row: VisitorAccess) => row.enabled ? '已授权' : '授权已停用'
const busy = ref(false)
const error = ref('')
const formError = ref('')
const dialog = ref(false)
const editing = ref(false)
const draft = reactive<VisitorDraft & { device: string }>({ device: '', enabled: true, listen: null, gateway_endpoint: null })
const request = new AbortController()
const defaults = { direct_timeout_ms: 3000, min_retry_interval_seconds: 15, max_retries_per_hour: 8 }
const retry = ref<{ [Field in keyof XtcpRetry]: number | null }>({ ...defaults })
const customRetry = ref(false)
const isXtcp = computed(() => props.mapping.kind === 'xtcp')
const isPrivate = computed(() => ['stcp', 'sudp', 'xtcp'].includes(props.mapping.kind))
const retryFields = [
  { key: 'direct_timeout_ms', label: '单次直连超时（毫秒）', min: 100, max: 3000 },
  { key: 'min_retry_interval_seconds', label: '最短恢复探测间隔（秒）', min: 1, max: 3600 },
  { key: 'max_retries_per_hour', label: '每小时最多恢复探测次数', min: 1, max: 60 },
] as const
const listenInput = computed({
  get: () => draft.listen ?? '',
  set: (value: string) => { draft.listen = value || null },
})
const gatewayInput = computed({
  get: () => draft.gateway_endpoint ?? '',
  set: (value: string) => { draft.gateway_endpoint = value || null },
})
const enabledInput = computed({
  get: () => draft.enabled,
  set: (value: boolean) => { draft.enabled = value },
})
const fallbackInput = computed({
  get: () => draft.xtcp_fallback ?? undefined,
  set: (value: string | undefined) => { draft.xtcp_fallback = value ?? null },
})
const visitors = computed(() => {
  const assigned = new Set(rows.value.map(row => row.device))
  return props.devices
    .filter(device => device.id !== props.mapping.provider && !assigned.has(device.id))
    .map(device => ({ value: device.id, label: device.label }))
})
const fallbackRoutes = computed(() => props.mappings
  .filter(mapping => mapping.kind === 'stcp' && mapping.enabled)
  .map(mapping => ({ value: mapping.path, label: `${mapping.label} · ${mapping.path}` })))
const names = computed(() => new Map(props.devices.map(device => [device.id, device.label])))
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => rows.value.filter(row =>
  (!status.value || statusLabel(row) === status.value)
  && matchesKeyword(filter.value, names.value.get(row.device) ?? row.device,
    row.listen ?? '未配置', row.gateway_endpoint ?? '未配置', row.xtcp_fallback, statusLabel(row))),
  () => [filter.value, status.value])

async function reload() {
  listReady.value = false
  rows.value = await listVisitors(props.mapping.path, request.signal)
  listReady.value = true
  error.value = ''
}

async function run(action: () => Promise<void>, inForm = false) {
  if (busy.value || request.signal.aborted) return
  busy.value = true
  if (inForm) formError.value = ''
  else error.value = ''
  try {
    await action()
  } catch (reason) {
    const target = inForm && dialog.value ? formError : error
    if (!request.signal.aborted) target.value = reason instanceof Error ? reason.message : '请求失败，请重试'
  } finally {
    busy.value = false
  }
}

function open(row?: VisitorAccess) {
  if (!props.canConfigure || busy.value || (!row && !listReady.value)) return
  editing.value = row !== undefined
  Object.assign(draft, {
    device: row?.device ?? '', enabled: row?.enabled ?? true,
    listen: row?.listen ?? null, gateway_endpoint: row?.gateway_endpoint ?? null,
    xtcp_fallback: row?.xtcp_fallback ?? null,
  })
  customRetry.value = row?.xtcp_retry != null
  retry.value = { ...(row?.xtcp_retry ?? defaults) }
  formError.value = ''
  dialog.value = true
}

function validateGatewayEndpoint(endpoint: string) {
  const match = /^(tls|tcp|quic|wss|ws|https(?:\+h1)?|http(?:\+h[12])?):\/\/([^/\s?#@\\]+)$/.exec(endpoint)
  if (!match) throw new Error('网关业务入口须填写受支持的协议、主机和端口，映射路径由平台下发')
  const [, protocol, authority] = match
  const address = /^(?:\[[^\]]+\]|[^:[\]]+)(?::(\d+))?$/.exec(authority)
  if (!address) throw new Error('请填写合法的网关主机和端口')
  const port = address[1]
  if (['tls', 'tcp', 'quic', 'ws'].includes(protocol) && !port) throw new Error('该协议须填写端口，例如 9653')
  if (port && (Number(port) < 1 || Number(port) > 65535)) throw new Error('网关端口须在 1 至 65535 之间')
}

function validateListener(listen: string) {
  const address = /^(?:\[([\da-f:.]+)(?:%(\d+))?\]|((?:\d{1,3}\.){3}\d{1,3})):(\d+)$/i.exec(listen)
  if (!address) throw new Error('请填写访问端的 IP 地址和端口，例如 127.0.0.1:18080 或 [::1]:18080')
  const [, ipv6, zone, ipv4, port] = address
  if (Number(port) < 1 || Number(port) > 65535) throw new Error('访问端监听端口须为 1 至 65535 的整数')
  if (ipv4) {
    const octets = ipv4.split('.')
    const first = Number(octets[0])
    if (octets.every(octet => /^(0|[1-9]\d{0,2})$/.test(octet) && Number(octet) <= 255)
      && !(first >= 224 && first <= 239) && ipv4 !== '255.255.255.255') return
  } else if (Number(zone ?? 0) <= 0xffff_ffff && URL.canParse(`http://[${ipv6}]`)) {
    const normalized = new URL(`http://[${ipv6}]`).hostname
    if (!/^\[ff[0-9a-f]{2}:/i.test(normalized)) return
  }
  throw new Error('访问端监听 IP 无效，请填写本机单播 IP 或通配 IP')
}

function save() {
  if (!props.canConfigure) return
  return run(async () => {
    if (!draft.device) throw new Error('请选择访问设备')
    const listen = draft.listen?.trim() || null
    const gateway_endpoint = draft.gateway_endpoint?.trim() || null
    if (!listen && (gateway_endpoint || customRetry.value || draft.xtcp_fallback)) throw new Error('请填写访问端监听地址')
    if (listen && !gateway_endpoint) throw new Error('请填写网关业务入口')
    if (listen) validateListener(listen)
    if (gateway_endpoint) validateGatewayEndpoint(gateway_endpoint)
    let xtcp_retry: XtcpRetry | null = null
    if (isXtcp.value && customRetry.value) {
      for (const field of retryFields) {
        const value = retry.value[field.key]
        if (value === null) throw new Error(`请填写${field.label}`)
        if (!Number.isInteger(value) || value < field.min || value > field.max) {
          throw new Error(`${field.label}须为 ${field.min} 至 ${field.max} 的整数`)
        }
      }
      xtcp_retry = retry.value as XtcpRetry
    }
    const xtcp_fallback = isXtcp.value && listen ? draft.xtcp_fallback ?? null : null
    const device = draft.device
    const settings = {
      enabled: draft.enabled, listen, gateway_endpoint, xtcp_retry, xtcp_fallback,
    }
    const saved = await saveVisitor(props.mapping.path, device, settings, request.signal)
    const updated = { ...settings, device, enabled: saved.enabled }
    const index = rows.value.findIndex(row => row.device === device)
    if (index < 0) rows.value.push(updated)
    else rows.value.splice(index, 1, updated)
    dialog.value = false
    message.success('访问授权已保存')
    await reload()
  }, true)
}

function revoke(row: VisitorAccess) {
  if (!props.canConfigure || busy.value) return
  Modal.confirm({
    centered: true, autoFocusButton: 'cancel', maskClosable: false,
    title: `撤销「${names.value.get(row.device) ?? row.device}」的访问授权？`,
    content: `该设备将无法连接 ${props.mapping.path}，已建立的会话也会结束。`,
    okText: '撤销授权', okType: 'danger',
    onOk: () => run(async () => {
      await removeVisitor(props.mapping.path, row.device, request.signal)
      rows.value = rows.value.filter(current => current.device !== row.device)
      message.success('访问授权已撤销')
      await reload()
    }),
  })
}

onMounted(() => run(reload))
onBeforeUnmount(() => request.abort())
</script>

<template>
  <section aria-label="访问授权">
    <div class="tools visitors-tools">
      <a-input-search v-model:value="filter" aria-label="搜索访问授权" placeholder="搜索设备或监听地址" allow-clear />
      <a-select v-model:value="status" aria-label="按状态筛选访问授权" placeholder="全部状态" :options="statuses" allow-clear />
      <a-button :loading="busy" @click="run(reload)">刷新</a-button>
      <a-button v-if="canConfigure" type="primary" :disabled="busy || !listReady || !visitors.length" @click="open()">添加访问授权</a-button>
    </div>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <business-table :data="visibleRows" :loading="busy" stripe custom-selection empty-text="暂无访问授权" :first-row="(page - 1) * pageSize">
      <vxe-column title="访问设备" :min-width="compact ? 126 : 150" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div class="visitor-device-name">{{ names.get(row.device) ?? row.device }}</div>
          <div v-if="compact" class="visitor-device-status">
            <div>{{ statusLabel(row) }}</div>
            <div>监听 {{ row.listen ?? '未配置' }}</div>
            <div>网关 {{ row.gateway_endpoint ?? '未配置' }}</div>
          </div>
          <div v-if="row.xtcp_fallback" class="retry-default">备用 <code>{{ row.xtcp_fallback }}</code></div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="本地监听" min-width="155">
        <template #default="{ row }">{{ row.listen ?? '未配置' }}</template>
      </vxe-column>
      <vxe-column v-if="!compact" title="网关业务入口" min-width="175" class-name="wrap-table-cell">
        <template #default="{ row }">{{ row.gateway_endpoint ?? '未配置' }}</template>
      </vxe-column>
      <vxe-column v-if="!compact" title="状态" min-width="130">
        <template #default="{ row }">
          <a-tag :color="row.enabled ? 'green' : 'default'">
            {{ statusLabel(row) }}
          </a-tag>
        </template>
      </vxe-column>
      <vxe-column v-if="canConfigure || canReadHistory" title="操作" :min-width="compact ? 96 : 200">
        <template #default="{ row }">
          <div class="visitor-row-actions" :class="{ 'visitor-row-actions-compact': compact }">
            <a-button v-if="canConfigure" type="link" :disabled="busy" @click="open(row)">编辑</a-button>
            <a-button v-if="canConfigure" type="link" danger :disabled="busy" @click="revoke(row)">撤销</a-button>
            <a-button v-if="canReadHistory" type="link" @click="emit('history', { kind: 'visitor', resource: mapping.path, device: row.device })">配置记录</a-button>
          </div>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <a-modal v-if="canConfigure" v-model:open="dialog" centered :title="editing ? '编辑访问授权' : '添加访问授权'"
      :keyboard="!busy" :closable="!busy" :mask-closable="false" :confirm-loading="busy"
      :cancel-button-props="{ disabled: busy }" ok-text="保存访问配置" @ok="save">
      <a-alert v-if="formError" :message="formError" type="error" show-icon />
      <a-form layout="vertical" :model="draft" @finish="save">
        <a-form-item label="访问设备" name="device" html-for="visitor-device" required>
          <a-input v-if="editing" id="visitor-device" :value="names.get(draft.device) ?? draft.device" readonly />
          <a-select v-else id="visitor-device" v-model:value="draft.device" :options="visitors" show-search option-filter-prop="label" placeholder="选择访问设备" />
        </a-form-item>
        <a-form-item label="访问端监听地址" name="listen" html-for="visitor-listen"
          :required="Boolean(gatewayInput.trim() || customRetry || fallbackInput)"
          extra="和网关业务入口一起填写。两项留空时仅授予访问权限。127.0.0.1 仅供本机访问。">
          <a-input id="visitor-listen" v-model:value="listenInput" placeholder="127.0.0.1:18080" />
        </a-form-item>
        <a-form-item label="网关业务入口" name="gateway_endpoint" html-for="visitor-gateway" :required="Boolean(listenInput.trim() || customRetry || fallbackInput)">
          <a-input id="visitor-gateway" v-model:value="gatewayInput" placeholder="wss://gateway.example.com:9653" :maxlength="240" />
          <template #extra>
            <span>业务入口默认端口为 9653。WSS 使用 wss://，TCP/TLS 使用 tls://，QUIC 使用 quic://。通过反向代理接入时可使用 ws:// 或 HTTP 双流。</span>
          </template>
        </a-form-item>
        <a-form-item label="允许访问" name="enabled" html-for="visitor-enabled"><Switch id="visitor-enabled" v-model:checked="enabledInput" /></a-form-item>
        <template v-if="isXtcp">
          <a-form-item label="XTCP 备用路径" name="xtcp_fallback" extra="可选同一访问设备已有授权的 STCP 路径。主映射设有强制额度上限时，继续使用主映射的中继。">
            <a-select v-model:value="fallbackInput" :options="fallbackRoutes" allow-clear placeholder="使用同映射中继" />
          </a-form-item>
          <a-form-item label="XTCP 直连恢复" :extra="customRetry ? '主路径和备用分别计算恢复探测次数。' : undefined">
            <Checkbox v-model:checked="customRetry">自定义直连超时与恢复探测</Checkbox>
            <p v-if="!customRetry" class="retry-default">直连超时 3 秒。使用中继时继续探测，探测间隔至少 15 秒。</p>
          </a-form-item>
          <a-form-item v-for="field in customRetry ? retryFields : []" :key="field.key" :label="field.label" :html-for="`xtcp-${field.key}`" required>
            <a-input-number :id="`xtcp-${field.key}`" v-model:value="retry[field.key]" :min="field.min" :max="field.max" :precision="0" />
          </a-form-item>
        </template>
      </a-form>
    </a-modal>
    <PrivateGrants v-if="isPrivate" :can-configure="canConfigureTemporary"
      :devices="devices" :mapping="mapping" />
  </section>
</template>

<style scoped>
.visitors-tools { display: flex; align-items: center; flex-wrap: wrap; gap: 0.625rem; }
.visitors-tools :deep(.ant-input-search) { width: min(100%, 20rem); }
.retry-default { margin: 4px 0 0; color: var(--console-muted); }
.visitor-device-name { overflow-wrap: anywhere; }
.visitor-device-status { color: var(--console-muted); font-size: 12px; line-height: 1.45; overflow-wrap: anywhere; }
.visitor-row-actions { display: flex; flex-wrap: wrap; gap: 2px; }
.visitor-row-actions-compact { align-items: flex-start; flex-direction: column; }
.visitor-row-actions-compact :deep(.ant-btn) { padding-inline: 4px; }
</style>
