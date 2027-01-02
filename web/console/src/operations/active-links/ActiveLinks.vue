<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { Mapping } from '../../api'
import { formatByteRate, formatBytes, formatDuration } from '../../display/quantities'
import { useCompactContent } from '../../layout/useCompactContent'
import ListPagination from '../../lists/ListPagination.vue'
import RecordTime from '../../lists/RecordTime.vue'
import { useConsole } from '../../store'
import ActiveLinkActions from './ActiveLinkActions.vue'
import ActiveLinkDetails from './ActiveLinkDetails.vue'
import { listActiveLinks, type ActiveLink } from './api'
import { isPublicLink, linkKind, linkKinds, linkSpeed, type LinkSample, type LinkSpeed } from './presentation'

const props = defineProps<{ mappings: Mapping[]; deviceLabel: (id: string) => string; path?: string; endpoint?: string; client?: string; provider?: string; visitor?: string }>()
const state = useConsole()
const compact = useCompactContent()
const list = ref<ActiveLink[]>([])
const time = ref(Date.now())
const total = ref(0)
const page = ref(1)
const size = ref(10)
const draftKeyword = ref('')
const keyword = ref('')
const kind = ref<string>()
const selectedPath = ref(props.path)
const routeMode = ref<'endpoint_direct' | 'server_relay'>()
const loading = ref(false)
const error = ref('')
const details = ref<ActiveLink>()
const detailsView = ref<InstanceType<typeof ActiveLinkDetails>>()
const operation = ref<{ link: ActiveLink; mode: 'limit' | 'close' }>()
const rates = ref(new Map<string, LinkSpeed>())
const labels = computed(() => new Map(props.mappings.map(mapping => [mapping.path, mapping.label])))
const mappingOptions = computed(() => props.mappings.map(mapping => ({ value: mapping.path, label: mapping.label || mapping.path })))
const canManageLinks = computed(() => state.can('mappings.edit') || state.can('public.manage'))
const lifetime = new AbortController()
let samples = new Map<string, LinkSample>()
let request: AbortController | undefined
let events: EventSource | undefined

const name = (link: ActiveLink) => labels.value.get(link.path) ?? (link.path || linkKind(link.kind))
const canManage = (link: ActiveLink) => state.can(isPublicLink(link) ? 'public.manage' : 'mappings.edit')
const hasOverride = (link: ActiveLink) => Boolean(link.bandwidth?.ingress || link.bandwidth?.egress)
const routeModeLabel = (mode: ActiveLink['route_mode']) => mode === 'endpoint_direct'
  ? '客户端直连 Endpoint'
  : mode === 'server_relay' ? 'Server 中继 Endpoint' : '路径未上报'

/** 首次进入和筛选变化使用普通查询，后续数据由 SSE 推送更新。 */
async function load(force = false) {
  if (request && !force) return
  request?.abort()
  const current = new AbortController()
  request = current
  const signal = AbortSignal.any([lifetime.signal, current.signal])
  if (force || !list.value.length) loading.value = true
  try {
    const result = await listActiveLinks({ page: page.value, page_size: size.value, keyword: keyword.value, kind: kind.value,
      path: selectedPath.value, endpoint_id: props.endpoint, route_mode: routeMode.value,
      client: props.client, provider: props.provider, visitor: props.visitor }, signal)
    if (signal.aborted) return
    const last = Math.max(1, Math.ceil(result.total / size.value))
    if (page.value > last) {
      page.value = last
      samples.clear()
      return void load(true)
    }
    applyPage(result)
    error.value = ''
  } catch (reason) {
    if (!signal.aborted) error.value = reason instanceof Error ? reason.message : '无法读取活动链路'
  } finally {
    if (request === current) {
      request = undefined
      loading.value = false
    }
  }
}

function applyPage(result: Awaited<ReturnType<typeof listActiveLinks>>) {
  const observed = result.sampled_at
  rates.value = new Map(result.items.map(row => [row.id, linkSpeed(row, observed, samples.get(row.id))]))
  samples = new Map(result.items.map(row => [row.id, { time: observed, up: row.bytes_up, down: row.bytes_down }]))
  time.value = observed
  total.value = result.total
  list.value = result.items
}

function queryString() {
  const query = new URLSearchParams({ page: String(page.value), page_size: String(size.value) })
  if (keyword.value) query.set('keyword', keyword.value)
  if (kind.value) query.set('kind', kind.value)
  if (selectedPath.value) query.set('path', selectedPath.value)
  if (props.endpoint) query.set('endpoint_id', props.endpoint)
  if (routeMode.value) query.set('route_mode', routeMode.value)
  if (props.client) query.set('client', props.client)
  if (props.provider) query.set('provider', props.provider)
  if (props.visitor) query.set('visitor', props.visitor)
  return query
}

function connectEvents() {
  events?.close()
  events = new EventSource('/api/v1/active-links/events?' + queryString())
  events.addEventListener('active_links', event => {
    try { applyPage(JSON.parse((event as MessageEvent).data)) } catch { error.value = '活动会话实时数据格式无效' }
  })
  events.onerror = () => { error.value = '活动会话实时连接中断，浏览器将自动重连' }
}

function search(value: string) {
  const query = value.trim()
  if (query !== keyword.value) keyword.value = query
}

function setPage(next: number, pageSize: number) {
  const target = pageSize === size.value ? next : 1
  if (target === page.value && pageSize === size.value) return
  size.value = pageSize
  page.value = target
  samples.clear()
  void load(true)
  connectEvents()
}

function operate(link: ActiveLink, mode: 'limit' | 'close') {
  if (link.closing || !canManage(link) || (mode === 'limit' && link.can_limit === false)) return
  operation.value = { link, mode }
}

function operationUpdated(link?: ActiveLink) {
  const id = operation.value?.link.id
  if (id) list.value = list.value.map(row => row.id === id ? link ?? { ...row, closing: true } : row)
  void load(true)
  void detailsView.value?.refresh(true)
}

watch([keyword, kind, routeMode, selectedPath], () => {
  page.value = 1
  samples.clear()
  void load(true)
  connectEvents()
})
watch(() => props.path, value => { selectedPath.value = value })
watch(() => operation.value && canManage(operation.value.link), allowed => {
  if (!allowed) operation.value = undefined
})

onMounted(() => {
  void load(true)
  connectEvents()
})
onBeforeUnmount(() => {
  lifetime.abort()
  request?.abort()
  events?.close()
})
</script>

<template>
  <section class="table-panel" aria-label="活动链路">
    <div class="tools active-link-tools">
      <a-input-search v-model:value="draftKeyword" aria-label="搜索活动链路" placeholder="搜索路径、地址或链路 ID"
        allow-clear :maxlength="256" @search="search" />
      <a-select v-if="!props.path" v-model:value="selectedPath" aria-label="按穿透业务筛选链路" placeholder="全部穿透业务"
        :options="mappingOptions" allow-clear show-search option-filter-prop="label" />
      <a-select v-model:value="kind" aria-label="按协议筛选链路" placeholder="全部协议" :options="linkKinds" allow-clear />
      <a-select v-model:value="routeMode" aria-label="按 Endpoint 路径筛选链路" placeholder="全部 Endpoint 路径"
        :options="[{ value: 'endpoint_direct', label: '客户端直连 Endpoint' }, { value: 'server_relay', label: 'Server 中继 Endpoint' }]" allow-clear />
      <a-button :loading="loading" @click="load(true)">刷新</a-button>
      <a-tag color="green">实时更新</a-tag>
      <span v-if="total || list.length" class="link-sampled">更新于 <RecordTime :seconds="time / 1000" /></span>
    </div>
    <a-alert v-if="error" :message="error" type="error" show-icon closable class="active-link-error" @close="error = ''" />
    <business-table :data="list" :loading="loading" stripe :row-config="{ keyField: 'id' }"
      empty-text="暂无匹配的活动链路" :first-row="(page - 1) * size">
      <vxe-column title="映射 / 链路" :min-width="compact ? 120 : 190" class-name="wrap-table-cell">
        <template #default="{ row }">
          <a-button type="link" class="active-link-name" @click="details = row">{{ name(row) }}</a-button>
          <div class="active-link-meta">
            <code v-if="row.path && row.path !== name(row)">{{ row.path }}</code>
            <span>{{ linkKind(row.kind) }}</span>
            <span v-if="!compact && row.transport">{{ row.transport }}</span>
          </div>
          <div v-if="compact" class="active-link-meta">
            <span>{{ row.peer || '—' }}</span>
            <span>{{ formatDuration(Math.max(0, time - row.started_at_ms)) }}</span>
          </div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="来源 / 提供端" min-width="150" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div>{{ row.peer || '—' }}</div>
          <div class="active-link-meta">提供端：{{ row.provider ? deviceLabel(row.provider) : '—' }}</div>
          <div class="active-link-meta">访问端：{{ row.visitor ? deviceLabel(row.visitor) : '—' }}</div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="入口端点" min-width="130" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div>{{ row.endpoint_id || '服务器入口' }}</div>
          <div class="active-link-meta">{{ row.endpoint_path || (row.endpoint_id ? '未上报入口地址' : '—') }}</div>
          <div v-if="row.endpoint_id" class="active-link-meta">{{ routeModeLabel(row.route_mode) }}</div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="持续时间" min-width="112">
        <template #default="{ row }">{{ formatDuration(Math.max(0, time - row.started_at_ms)) }}</template>
      </vxe-column>
      <vxe-column v-if="!compact" title="入向 / 出向" min-width="168">
        <template #default="{ row }">
          <div>{{ formatBytes(row.bytes_up) }} / {{ formatBytes(row.bytes_down) }}</div>
          <div class="active-link-meta">{{ formatByteRate(rates.get(row.id)?.up) }} / {{ formatByteRate(rates.get(row.id)?.down) }}</div>
        </template>
      </vxe-column>
      <vxe-column title="状态" :width="compact ? 85 : 105">
        <template #default="{ row }">
          <a-tag :color="row.closing ? 'orange' : 'green'">{{ row.closing ? '正在断开' : '通信中' }}</a-tag>
          <div v-if="hasOverride(row)" class="active-link-meta">已设限速</div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact && canManageLinks" title="操作" width="125" fixed="right">
        <template #default="{ row }">
          <div v-if="canManage(row)" class="active-link-actions">
            <a-button v-if="row.can_limit !== false" size="small" type="text" :disabled="row.closing"
              :aria-label="'限速 ' + name(row) + ' ' + (row.peer || row.id)" @click="operate(row, 'limit')">限速</a-button>
            <a-button size="small" type="text" danger :disabled="row.closing"
              :aria-label="'断开 ' + name(row) + ' ' + (row.peer || row.id)" @click="operate(row, 'close')">断开</a-button>
          </div>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="size" :total="total" :disabled="loading" @change="setPage" />
  </section>
  <ActiveLinkDetails v-if="details" :key="details.id" ref="detailsView" :initial="details" :name="name(details)"
    :device-label="deviceLabel" :can-manage="canManage" @close="details = undefined" @operate="operate" />
  <ActiveLinkActions v-if="operation" :key="operation.link.id + operation.mode" :link="operation.link"
    :mode="operation.mode" :name="name(operation.link)" @close="operation = undefined" @updated="operationUpdated" />
</template>

<style scoped>
.active-link-tools :deep(.ant-input-search) { inline-size: min(100%, 340px); }
.active-link-tools :deep(.ant-select) { min-inline-size: 114px; }
.link-sampled, .active-link-meta { color: var(--console-muted); font-size: 12px; }
.active-link-meta { display: flex; gap: 8px; flex-wrap: wrap; margin-block-start: 3px; }
.active-link-meta code { overflow-wrap: anywhere; }
.active-link-name { padding-inline: 0; block-size: auto; white-space: normal; text-align: start; }
.active-link-actions { display: flex; gap: 4px; }
.active-link-error { margin-block-end: 12px; }
</style>
