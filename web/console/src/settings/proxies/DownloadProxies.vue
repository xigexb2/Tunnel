<script setup lang="ts">
import { formatLatency } from '../../display/quantities'
import { computed, onMounted, onScopeDispose, reactive, ref } from 'vue'
import { Checkbox, message } from 'ant-design-vue'
import { ApiError } from '../../api'
import ListPagination from '../../lists/ListPagination.vue'
import { listPageSizes } from '../../lists/useListPage'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import ProxyEditor from './ProxyEditor.vue'
import ProxyReportDrawer from './ProxyReportDrawer.vue'
import {
  checkProxy, exportProxies, importProxies, listProxies, maxProxyFileImport, proxyAddress, proxyOptions,
  proxyCountry, proxyProtocols, proxyQuality, removeProxy, saveProxy, statusView,
  type DownloadProxy, type ProxyImportItem, type ProxyQuery, type ProxySort,
} from './api'

const props = withDefaults(defineProps<{ canManage?: boolean }>(), { canManage: true })
const lifetime = new AbortController()
const rows = ref<DownloadProxy[]>([])
const choices = ref<DownloadProxy[]>([])
const query = reactive<ProxyQuery>({})
const currentPage = ref(1)
const pageSize = ref<number>(listPageSizes[0])
const total = ref(0)
const names = computed(() => new Map([...choices.value, ...rows.value].map(row => [row.id, row.name])))
const selected = reactive(new Set<string>())
const loading = ref(false)
const mutation = ref(false)
const batch = ref<'test' | 'quality' | 'delete'>()
const rowChecks = reactive(new Map<string, 'test' | 'quality'>())
const loadingError = ref('')
const editorOpen = ref(false)
const editorRow = ref<DownloadProxy>()
const editorError = ref('')
const reportRow = ref<DownloadProxy>()
const deleteRows = ref<DownloadProxy[]>()
const fileInput = ref<HTMLInputElement>()
const allChecked = computed(() => rows.value.length > 0 && rows.value.every(row => selected.has(row.id)))
const someChecked = computed(() => rows.value.some(row => selected.has(row.id)))
const filterStatuses = [{ value: '', label: '全部状态' },
  ...Object.entries(statusView).map(([value, item]) => ({ value, label: item.label }))]
const filterProtocols = [{ value: '', label: '全部协议' }, ...proxyProtocols]
const busy = computed(() => mutation.value || Boolean(batch.value) || rowChecks.size > 0)
const filteredByCheck = computed(() => Boolean(query.status) || query.sort === 'status' || query.sort === 'latency_ms')
const time = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'short', timeStyle: 'short' })
let request: AbortController | undefined

function formatDate(seconds?: number | null) {
  return seconds ? time.format(new Date(seconds * 1000)) : '—'
}

function explain(reason: unknown, fallback: string) {
  return reason instanceof ApiError ? reason.message : fallback
}

async function load(page = currentPage.value, size = pageSize.value) {
  request?.abort()
  const pending = new AbortController()
  request = pending
  loading.value = true
  loadingError.value = ''
  try {
    const result = await listProxies(page, size, { ...query, keyword: query.keyword?.trim() }, pending.signal)
    if (pending.signal.aborted) return
    const lastPage = Math.max(1, Math.ceil(result.total / size))
    if (page > lastPage && !result.items.length) {
      await load(lastPage, size)
      return
    }
    rows.value = result.items
    total.value = result.total
    currentPage.value = result.page
    pageSize.value = result.page_size
    selected.clear()
  } catch (reason) {
    if (!pending.signal.aborted) loadingError.value = explain(reason, '无法读取代理列表，请重试。')
  } finally {
    if (!pending.signal.aborted) loading.value = false
  }
}

function toggleSelection(id: string, checked: boolean) {
  if (checked) selected.add(id)
  else selected.delete(id)
}

function changeSort({ field, order }: { field: ProxySort; order: ProxyQuery['order'] | null }) {
  query.sort = order ? field : undefined
  query.order = order ?? undefined
  void load(1)
}

async function openEditor(row?: DownloadProxy) {
  if (!props.canManage || busy.value) return
  editorRow.value = row
  editorError.value = ''
  choices.value = rows.value
  editorOpen.value = true
  try {
    choices.value = await proxyOptions(lifetime.signal)
  } catch {
    if (!lifetime.signal.aborted) message.warning('只能选择当前页的备用代理，请刷新重试。')
  }
}

async function commit(action: () => Promise<unknown>, success: string, inEditor: boolean) {
  if (!props.canManage || busy.value) return
  mutation.value = true
  editorError.value = ''
  try {
    await action()
    if (lifetime.signal.aborted) return
    message.success(success)
    editorOpen.value = false
    await load()
  } catch (reason) {
    if (lifetime.signal.aborted) return
    const error = explain(reason, '代理配置无法更新，请重试。')
    if (inEditor) editorError.value = error
    else message.error(error)
  } finally {
    mutation.value = false
  }
}

function keepResult(updated: DownloadProxy) {
  rows.value = rows.value.map(row => row.id === updated.id ? updated : row)
}

async function check(row: DownloadProxy, action: 'test' | 'quality', quiet = false) {
  rowChecks.set(row.id, action)
  try {
    const result = await checkProxy(row.id, action, lifetime.signal)
    if (lifetime.signal.aborted) return false
    keepResult(result)
    if (!quiet && action === 'quality') reportRow.value = result
    if (!quiet && action === 'test') {
      if (result.status === 'available') {
        message.success('代理连接正常' + (result.latency_ms == null ? '' : '，延迟 ' + result.latency_ms + ' ms'))
      } else message.warning('代理连接失败，请检查地址和认证设置。')
    }
    if (!quiet && filteredByCheck.value) await load()
    return result.status === 'available'
  } catch (reason) {
    if (!quiet && !lifetime.signal.aborted) message.error(explain(reason, '代理检测失败，请重试。'))
    return false
  } finally {
    rowChecks.delete(row.id)
  }
}

async function batchCheck(action: 'test' | 'quality') {
  if (!props.canManage || busy.value || !selected.size) return
  const targets = rows.value.filter(row => selected.has(row.id))
  batch.value = action
  let passed = 0
  try {
    for (const row of targets) {
      if (lifetime.signal.aborted) return
      if (await check(row, action, true)) passed += 1
    }
    if (!lifetime.signal.aborted) {
      if (filteredByCheck.value) await load()
      message.info('已检测 ' + targets.length + ' 个代理，通过 ' + passed + ' 个。')
    }
  } finally {
    batch.value = undefined
  }
}

async function confirmDelete() {
  if (!props.canManage || busy.value || !deleteRows.value?.length) return
  const targets = deleteRows.value
  batch.value = 'delete'
  let removed = 0
  try {
    for (const row of targets) {
      if (lifetime.signal.aborted) return
      await removeProxy(row.id, lifetime.signal)
      removed++
    }
    message.success('已删除 ' + removed + ' 个代理')
  } catch (reason) {
    if (!lifetime.signal.aborted) message.error(explain(reason, '部分代理无法删除，请重试。'))
  } finally {
    batch.value = undefined
    deleteRows.value = undefined
    if (!lifetime.signal.aborted) await load()
  }
}

async function importFile(event: Event) {
  const input = event.currentTarget as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!props.canManage || busy.value || !file) return
  if (file.size > 262144) {
    message.error('请选择不超过 256 KB 的代理配置文件。')
    return
  }
  try {
    const fileData: unknown = JSON.parse(await file.text())
    if (!fileData || typeof fileData !== 'object' || !('items' in fileData) || !Array.isArray(fileData.items) || !fileData.items.length) {
      throw new Error('代理配置文件格式不正确')
    }
    if (fileData.items.length > maxProxyFileImport) {
      message.error('每次最多可导入 ' + maxProxyFileImport + ' 个代理。')
      return
    }
    const items: ProxyImportItem[] = fileData.items.map((row: ProxyImportItem) => ({
      id: row.id, name: row.name, protocol: row.protocol, host: row.host, port: row.port, enabled: row.enabled,
      username: row.username, password: row.password, expires_at: row.expires_at, fallback_id: row.fallback_id,
    }))
    await commit(() => importProxies({ items }, lifetime.signal), '代理配置已导入', false)
  } catch {
    message.error('代理配置文件格式不正确，请选择有效的 JSON 文件。')
  }
}

async function exportFile() {
  if (busy.value) return
  mutation.value = true
  try {
    const exported = await exportProxies(lifetime.signal)
    if (lifetime.signal.aborted) return
    const blob = new Blob([JSON.stringify(exported, null, 2) + '\n'], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = 'tunnel-download-proxies.json'
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  } catch (reason) {
    if (!lifetime.signal.aborted) message.error(explain(reason, '无法导出代理配置，请重试。'))
  } finally {
    mutation.value = false
  }
}

onMounted(() => void load())
onScopeDispose(() => {
  lifetime.abort()
  request?.abort()
})
</script>

<template>
  <section class="table-panel proxies-panel" aria-label="代理配置">
    <a-alert v-if="loadingError" type="error" show-icon :message="loadingError" />
    <div class="proxy-toolbar">
      <div class="filters">
        <a-input-search v-model:value="query.keyword" placeholder="搜索名称或地址" aria-label="搜索代理" allow-clear
          :disabled="busy" @search="load(1)" />
        <a-select v-model:value="query.protocol" :options="filterProtocols" placeholder="全部协议" aria-label="筛选协议"
          :disabled="busy" @change="load(1)" />
        <a-select v-model:value="query.status" :options="filterStatuses" placeholder="全部状态" aria-label="筛选状态"
          :disabled="busy" @change="load(1)" />
      </div>
      <div class="actions">
        <a-button :loading="loading" :disabled="busy" @click="load()">刷新</a-button>
        <template v-if="canManage">
          <a-button :disabled="busy || !selected.size" :loading="batch === 'test'" @click="batchCheck('test')">测试连接</a-button>
          <a-button :disabled="busy || !selected.size" :loading="batch === 'quality'" @click="batchCheck('quality')">批量质量检测</a-button>
          <a-button danger :disabled="busy || !selected.size"
            @click="deleteRows = rows.filter(row => selected.has(row.id))">删除</a-button>
          <a-button :disabled="busy" @click="fileInput?.click()">导入</a-button>
          <input ref="fileInput" type="file" accept="application/json,.json" hidden @change="importFile" />
        </template>
        <a-button :disabled="busy" @click="exportFile">导出</a-button>
        <a-button v-if="canManage" type="primary" :disabled="busy" @click="openEditor()">添加代理</a-button>
      </div>
    </div>
    <business-table :data="rows" :loading="loading" :row-config="{ keyField: 'id' }" empty-text="暂无匹配的代理"
      custom-selection :first-row="(currentPage - 1) * pageSize" :sort-config="{ remote: true, trigger: 'cell' }" @sort-change="changeSort">
      <template #selection>
        <vxe-column v-if="canManage" title="选择" width="58">
          <template #header>
            <Checkbox :checked="allChecked" :indeterminate="someChecked && !allChecked" :disabled="loading || busy || !rows.length"
              aria-label="选择当前页所有代理" @update:checked="rows.forEach(row => toggleSelection(row.id, $event))" />
          </template>
          <template #default="{ row }">
            <Checkbox :checked="selected.has(row.id)" :disabled="loading || busy" :aria-label="'选择 ' + row.name"
              @update:checked="toggleSelection(row.id, $event)" />
          </template>
        </vxe-column>
      </template>
      <vxe-column field="name" title="名称" min-width="135" sortable class-name="wrap-table-cell" />
      <vxe-column field="protocol" title="协议" width="96" sortable><template #default="{ row }">
        <a-tag>{{ row.protocol.toUpperCase() }}</a-tag>
      </template></vxe-column>
      <vxe-column title="地址" min-width="165" class-name="wrap-table-cell"><template #default="{ row }">
        <code>{{ proxyAddress(row) }}</code>
      </template></vxe-column>
      <vxe-column title="备用代理" min-width="112" class-name="wrap-table-cell"><template #default="{ row }">
        {{ row.fallback_id ? (names.get(row.fallback_id) ?? '已配置') : '—' }}
      </template></vxe-column>
      <vxe-column title="认证" min-width="96" class-name="wrap-table-cell"><template #default="{ row }">
        <span>{{ row.username || '—' }}</span><div v-if="row.has_password" class="note">已保存密码</div>
      </template></vxe-column>
      <vxe-column title="出口" min-width="120" class-name="wrap-table-cell"><template #default="{ row }">
        <span>{{ row.country_code ? proxyCountry(row.country_code) : row.exit_ip ?? '—' }}</span>
        <div v-if="row.country_code && row.exit_ip" class="note">{{ row.exit_ip }}</div>
      </template></vxe-column>
      <vxe-column field="latency_ms" title="延迟" width="105" sortable><template #default="{ row }">
        <span>{{ formatLatency(row.latency_ms) }}</span>
        <div v-if="row.quality" class="note">质量 {{ proxyQuality(row.quality) }}</div>
      </template></vxe-column>
      <vxe-column field="expires_at" title="有效期" min-width="115" sortable><template #default="{ row }">
        {{ row.expires_at == null ? '长期有效' : formatDate(row.expires_at) }}
      </template></vxe-column>
      <vxe-column field="created_at" title="创建时间" min-width="140" sortable><template #default="{ row }">
        <span>{{ formatDate(row.created_at) }}</span>
        <div v-if="row.tested_at" class="note">检测于 {{ formatDate(row.tested_at) }}</div>
      </template></vxe-column>
      <vxe-column field="status" title="状态" width="100" sortable><template #default="{ row }">
        <a-tag :color="statusView[row.status as keyof typeof statusView].color">{{ statusView[row.status as keyof typeof statusView].label }}</a-tag>
      </template></vxe-column>
      <vxe-column v-if="canManage" title="操作" min-width="225"><template #default="{ row }">
        <div class="row-actions">
          <a-button type="link" size="small" :disabled="busy" :loading="rowChecks.get(row.id) === 'test'"
            @click="check(row, 'test')">测试连接</a-button>
          <a-button type="link" size="small" :disabled="busy" :loading="rowChecks.get(row.id) === 'quality'"
            @click="check(row, 'quality')">质量检测</a-button>
          <a-button type="link" size="small" :disabled="busy" @click="openEditor(row)">编辑</a-button>
          <a-button type="link" danger size="small" :disabled="busy" @click="deleteRows = [row]">删除</a-button>
        </div>
      </template></vxe-column>
    </business-table>
    <ListPagination :page="currentPage" :page-size="pageSize" :total="total" :disabled="loading || busy" @change="load" />
  </section>
  <ProxyEditor v-if="editorOpen" :row="editorRow" :choices="choices" :busy="mutation" :error="editorError"
    @close="editorOpen = false" @save="config => commit(() => saveProxy(editorRow?.id, config, lifetime.signal), '代理已保存', true)"
    @import="payload => commit(() => importProxies(payload, lifetime.signal), '代理已导入', true)" />
  <ProxyReportDrawer v-if="reportRow" :row="reportRow" @close="reportRow = undefined" />
  <BusinessDrawer v-if="deleteRows" title="删除代理" :busy="batch === 'delete'" @close="deleteRows = undefined">
    <p>确定删除所选的 {{ deleteRows.length }} 个代理？</p>
    <template #footer="{ requestClose }">
      <a-button @click="requestClose">取消</a-button>
      <a-button type="primary" danger :loading="batch === 'delete'" @click="confirmDelete">删除</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.proxies-panel { display: grid; gap: 12px; }
.proxy-toolbar, .filters, .actions, .row-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.proxy-toolbar { justify-content: space-between; }
.filters > :first-child { inline-size: min(240px, 100%); }
.filters :deep(.ant-select) { min-inline-size: 106px; }
.actions { justify-content: flex-end; }
.row-actions { gap: 2px; }
.row-actions :deep(button) { padding-inline: 4px; }
.note { color: var(--console-muted); font-size: 12px; }
@media (max-width: 640px) { .filters, .actions { justify-content: flex-start; inline-size: 100%; } }
</style>
