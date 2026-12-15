<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { Modal, message, Tabs as ATabs, TabPane as ATabPane } from 'ant-design-vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { useCompactContent } from '../../layout/useCompactContent'
import type { Client } from '../../api'
import { SERVER_PROVIDER, SERVER_PROVIDER_LABEL } from '../../operations/server-provider'
import ListPagination from '../../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../../lists/useListPage'
import { useConsole } from '../../store'
import RoutePathEditor from './RoutePathEditor.vue'
import HealthStatus from '../health/HealthStatus.vue'
import { removeRoutePath, routeEndpoint, routePaths, type RouteIngress, type RoutePath, type RouteTarget } from './route-ingress-api'

const props = defineProps<{ route: RouteIngress; clients: Client[] }>()
const emit = defineEmits<{ close: [] }>()
const consoleState = useConsole()
const compact = useCompactContent()
const tab = ref('paths')
const keyword = ref('')
const status = ref<'ready' | 'waiting' | 'off'>()
const rows = ref<RoutePath[]>([])
const error = ref('')
const loading = ref(false)
const removing = ref(false)
const reload = ref(0)
const editor = ref<{ row?: RoutePath }>()
const clientsById = computed(() => new Map(props.clients.map(client => [client.id, client.label])).set(SERVER_PROVIDER, SERVER_PROVIDER_LABEL))
const states = {
  ready: { label: '监听就绪', color: 'green' },
  waiting: { label: '未监听', color: 'orange' },
  off: { label: '已停用', color: 'default' },
}
function statusOf(row: RoutePath) {
  return !row.enabled ? 'off' : row.listening ? 'ready' : 'waiting'
}
const statuses = Object.entries(states).map(([value, { label }]) => ({ value, label }))
const endpoint = computed(() => routeEndpoint(props.route))
const { page, pageSize, total, visibleRows, setPage } = useListPage(() => rows.value.filter(row =>
  (!status.value || statusOf(row) === status.value) &&
  matchesKeyword(keyword.value, row.label, row.path, endpoint.value + row.path,
    ...row.targets.flatMap(target => [target.protocol, target.target, clientsById.value.get(target.provider)]))),
  () => [keyword.value, status.value, props.route.id],
)

watch([() => props.route.id, reload], async ([id], _, cleanup) => {
  const request = new AbortController()
  cleanup(() => request.abort())
  loading.value = true
  error.value = ''
  try {
    const result = await routePaths(id, request.signal)
    if (!request.signal.aborted) rows.value = result
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof Error ? reason.message : '路径列表加载失败'
  } finally {
    if (!request.signal.aborted) loading.value = false
  }
}, { immediate: true })

function targetText(row: RouteTarget) {
  return row.protocol.toUpperCase() + ' · ' + row.target + ' · ' + (clientsById.value.get(row.provider) ?? row.provider)
}

function confirmRemoval(row: RoutePath) {
  if (!consoleState.can('mappings.delete') || removing.value) return
  Modal.confirm({
    centered: true, autoFocusButton: 'cancel', maskClosable: false,
    title: '删除路径 ' + row.path,
    content: '此路径下的所有目标也会删除，现有连接将关闭。',
    okText: '删除', okType: 'danger', cancelText: '取消',
    onOk: async () => {
      removing.value = true
      error.value = ''
      try {
        await removeRoutePath(props.route.id, row)
        reload.value += 1
        message.success('路径已删除')
      } catch (reason) {
        message.error(reason instanceof Error ? reason.message : '路径删除失败')
      } finally {
        removing.value = false
      }
    },
  })
}

function saved() {
  editor.value = undefined
  reload.value += 1
  message.success('路径已保存')
}
</script>

<template>
  <BusinessDrawer :title="route.label" :description="endpoint" :width="860" @close="emit('close')">
    <template #summary>
      <div class="route-entry-summary">
        <a-tag>{{ route.kind.toUpperCase() }}</a-tag>
        <span>外部端口 {{ route.port }}</span>
        <span v-if="!loading && !error">{{ rows.length }} 条路径</span>
      </div>
    </template>
    <a-tabs v-model:active-key="tab">
      <a-tab-pane key="paths" tab="URL 路径">
        <a-alert v-if="error" class="route-path-error" type="error" show-icon :message="error" />
        <div class="tools">
          <a-input-search v-model:value="keyword" aria-label="搜索 URL 路径" placeholder="搜索路径、名称、目标或客户端" allow-clear />
          <a-select v-model:value="status" aria-label="按路径状态筛选" placeholder="全部状态" :options="statuses" allow-clear />
          <a-button :loading="loading" @click="reload += 1">刷新</a-button>
          <a-button v-if="consoleState.can('mappings.create')" type="primary" @click="editor = {}">添加 URL 路径</a-button>
        </div>
        <business-table :data="visibleRows" :loading="loading" stripe empty-text="暂无 URL 路径" :first-row="(page - 1) * pageSize">
          <vxe-column :title="compact ? '路由路径' : '名称'" field="label" :min-width="compact ? 90 : 100" class-name="wrap-table-cell">
            <template #default="{ row }">
              <div>{{ row.label }}</div>
              <div v-if="compact" class="route-path-summary">
                <code>{{ row.path }}</code>
                <a-tag :color="states[statusOf(row)].color">{{ states[statusOf(row)].label }}</a-tag>
                <HealthStatus v-if="row.health" :health="row.health" :kind="row.health_check?.kind" />
                <ul class="target-list">
                  <li v-for="target in row.targets" :key="targetText(target)">
                    {{ targetText(target) }}
                    <HealthStatus v-if="target.health && row.health_check" :health="target.health" />
                  </li>
                </ul>
              </div>
            </template>
          </vxe-column>
          <vxe-column v-if="!compact" title="路径" field="path" min-width="140" class-name="wrap-table-cell" />
          <vxe-column v-if="!compact" title="目标" min-width="220" class-name="wrap-table-cell">
            <template #default="{ row }">
              <ul class="target-list">
                <li v-for="target in row.targets" :key="targetText(target)">
                  {{ targetText(target) }}
                  <HealthStatus v-if="target.health && row.health_check" :health="target.health" />
                </li>
              </ul>
            </template>
          </vxe-column>
          <vxe-column v-if="!compact" title="状态" width="92"><template #default="{ row }">
            <a-tag :color="states[statusOf(row)].color">{{ states[statusOf(row)].label }}</a-tag>
          </template></vxe-column>
          <vxe-column v-if="!compact" title="健康检查" width="164"><template #default="{ row }">
            <HealthStatus v-if="row.health" :health="row.health" :kind="row.health_check?.kind" />
          </template></vxe-column>
          <vxe-column v-if="consoleState.can('mappings.edit') || consoleState.can('mappings.delete')"
            title="操作" :width="compact ? 66 : 130" fixed="right">
            <template #default="{ row }">
              <div class="route-path-actions">
                <a-button v-if="consoleState.can('mappings.edit')" size="small" type="link" @click="editor = { row }">编辑</a-button>
                <a-button v-if="consoleState.can('mappings.delete')" size="small" type="link" danger @click="confirmRemoval(row)">删除</a-button>
              </div>
            </template>
          </vxe-column>
        </business-table>
        <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
      </a-tab-pane>
      <a-tab-pane key="entry" tab="入口信息">
        <dl class="compact-card__facts route-entry-details">
          <div><dt>域名</dt><dd>{{ route.host }}</dd></div>
          <div><dt>协议</dt><dd>{{ route.kind.toUpperCase() }}</dd></div>
          <div><dt>外部端口</dt><dd>{{ route.port }}</dd></div>
          <div class="route-entry-address"><dt>连接地址</dt><dd><code>{{ endpoint }}</code></dd></div>
        </dl>
      </a-tab-pane>
    </a-tabs>
  </BusinessDrawer>
  <RoutePathEditor v-if="editor && consoleState.can(editor.row ? 'mappings.edit' : 'mappings.create')"
    :key="editor.row?.id ?? 'new'" :route="route" :path="editor.row" :clients="clients"
    @changed="saved" @close="editor = undefined" />
</template>

<style scoped>
.route-entry-summary { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; }
.route-entry-summary > .ant-tag { margin: 0; }
.route-entry-details {
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 150px), 1fr));
  gap: 16px;
  margin: 0;
  padding: 16px;
  border: 1px solid var(--console-border);
  border-radius: 10px;
  background: var(--console-surface-muted);
}
.route-entry-address { grid-column: 1 / -1; }
.route-path-error { margin-block-end: 16px; }
.target-list { margin: 4px 0; padding-inline-start: 18px; overflow-wrap: anywhere; white-space: normal; }
.route-path-summary { display: grid; gap: 4px; justify-items: start; margin-block-start: 4px; color: var(--console-muted); }
@media (max-width: 767px) {
  .route-path-actions { display: flex; flex-direction: column; }
  .route-path-actions :deep(.ant-btn) { min-block-size: 30px; padding-inline: 2px; }
}
</style>
