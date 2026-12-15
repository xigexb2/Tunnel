<script setup lang="ts">
import { ref, watch } from 'vue'
import { Modal, message } from 'ant-design-vue'
import type { Client } from '../../api'
import { useCompactContent } from '../../layout/useCompactContent'
import ListPagination from '../../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../../lists/useListPage'
import { useConsole } from '../../store'
import RouteIngressEditor from './RouteIngressEditor.vue'
import RoutePathList from './RoutePathList.vue'
import { removeRouteIngress, routeEndpoint, routeIngresses, routePaths, type RouteIngress, type RouteKind } from './route-ingress-api'

const props = defineProps<{ owner: string; clients: Client[]; createRevision: number }>()
const consoleState = useConsole()
const compact = useCompactContent()
const keyword = ref('')
const kind = ref<RouteKind>()
const rows = ref<RouteIngress[]>([])
const error = ref('')
const loading = ref(false)
const opening = ref(false)
const reload = ref(0)
const detail = ref<RouteIngress>()
const editor = ref<{ row?: RouteIngress; hasPaths: boolean }>()
const kinds = [{ value: 'ws', label: 'WS' }, { value: 'wss', label: 'WSS' }]
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => rows.value.filter(row =>
  (!kind.value || row.kind === kind.value) && matchesKeyword(keyword.value, row.label, row.host, row.kind, String(row.port), routeEndpoint(row))),
  () => [keyword.value, kind.value, props.owner],
)

watch([() => props.owner, reload], async ([owner], _, cleanup) => {
  const request = new AbortController()
  cleanup(() => request.abort())
  if (!owner) return
  loading.value = true
  error.value = ''
  try {
    const result = await routeIngresses(request.signal)
    if (!request.signal.aborted) rows.value = result
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '路由入口列表加载失败'
  } finally {
    if (!request.signal.aborted) loading.value = false
  }
}, { immediate: true })

function create() {
  if (!consoleState.can('mappings.create')) return
  editor.value = { hasPaths: false }
}
watch(() => props.createRevision, create, { immediate: props.createRevision > 0 })

async function edit(row: RouteIngress) {
  if (opening.value || !consoleState.can('mappings.edit')) return
  opening.value = true
  error.value = ''
  try {
    const children = await routePaths(row.id)
    editor.value = { row, hasPaths: children.length > 0 }
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '入口路径加载失败'
  } finally {
    opening.value = false
  }
}

function remove(row: RouteIngress) {
  if (!consoleState.can('mappings.delete')) return
  Modal.confirm({
    centered: true, autoFocusButton: 'cancel', maskClosable: false,
    title: '删除入口 ' + row.label,
    content: '请先删除此入口下的所有 URL 路径。',
    okText: '删除', okType: 'danger', cancelText: '取消',
    onOk: async () => {
      try {
        await removeRouteIngress(row)
        reload.value += 1
        message.success('入口已删除')
      } catch (reason) {
        message.error(reason instanceof Error ? reason.message : '入口删除失败')
      }
    },
  })
}

function saved(row: RouteIngress) {
  const created = !editor.value?.row
  editor.value = undefined
  reload.value += 1
  if (created) detail.value = row
  message.success('入口已保存')
}
</script>

<template>
  <section class="table-panel" aria-label="WebSocket 转 TCP/UDP">
    <p class="route-help">网关将 WS 或 WSS 消息内容转发到 TCP 或 UDP 服务。代理原生 WebSocket 服务请使用「业务路由」中的 Web 反向代理。</p>
    <a-alert v-if="error" class="route-list-error" type="error" show-icon :message="error" />
    <div class="tools">
      <a-input-search v-model:value="keyword" aria-label="搜索路由入口" placeholder="搜索名称、域名、协议或端口" allow-clear />
      <a-select v-model:value="kind" aria-label="按入口协议筛选" placeholder="全部协议" :options="kinds" allow-clear />
      <a-button :loading="loading" @click="reload += 1">刷新</a-button>
      <a-button v-if="consoleState.can('mappings.create')" type="primary" :disabled="opening" @click="create">新建转换入口</a-button>
    </div>
    <business-table :data="visibleRows" :loading="loading" stripe empty-text="暂无 WebSocket 转换入口" :first-row="(page - 1) * pageSize">
      <vxe-column :title="compact ? '路由入口' : '名称'" field="label" :min-width="compact ? 90 : 140" class-name="wrap-table-cell">
        <template #default="{ row }">
          <div>{{ row.label }}</div>
          <code v-if="compact" class="route-summary-address">{{ routeEndpoint(row) }}</code>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="入口" min-width="200" class-name="wrap-table-cell"><template #default="{ row }">
        <code>{{ routeEndpoint(row) }}</code>
      </template></vxe-column>
      <vxe-column v-if="!compact" title="协议" width="100"><template #default="{ row }">{{ row.kind.toUpperCase() }}</template></vxe-column>
      <vxe-column v-if="!compact" title="外部端口" field="port" width="100" />
      <vxe-column title="操作" :width="compact ? 78 : 190" fixed="right"><template #default="{ row }">
        <div class="route-actions">
          <a-button type="link" size="small" @click="detail = row">详情</a-button>
          <a-button v-if="consoleState.can('mappings.edit')" type="link" size="small" :disabled="opening" @click="edit(row)">编辑入口</a-button>
          <a-button v-if="consoleState.can('mappings.delete')" type="link" size="small" danger @click="remove(row)">删除</a-button>
        </div>
      </template></vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <RoutePathList v-if="detail" :key="detail.id" :route="detail" :clients="clients" @close="detail = undefined" />
    <RouteIngressEditor v-if="editor && consoleState.can(editor.row ? 'mappings.edit' : 'mappings.create')" :key="editor.row?.id ?? 'new'"
      :current="editor.row" :owner="owner" :has-paths="editor.hasPaths" @saved="saved" @close="editor = undefined" />
  </section>
</template>

<style scoped>
.route-list-error { margin-block-end: 16px; }
.route-help { color: var(--console-muted); margin: 0 0 12px; }
.route-summary-address { display: block; margin-block-start: 4px; color: var(--console-muted); }
@media (max-width: 767px) {
  .route-actions { display: flex; flex-direction: column; }
  .route-actions :deep(.ant-btn) { min-block-size: 30px; padding-inline: 2px; }
}
</style>
