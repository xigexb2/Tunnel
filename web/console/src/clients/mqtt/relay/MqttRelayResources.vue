<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { message, Modal } from 'ant-design-vue'
import { ApiError } from '../../../api'
import { useCompactContent } from '../../../layout/useCompactContent'
import ListPagination from '../../../lists/ListPagination.vue'
import { listPageSizes } from '../../../lists/useListPage'
import { useConsole } from '../../../store'
import { brokerAddress, deleteMqttRelay, mqttRelays, securityLabel, type MqttRelay } from './api'
import MqttRelayActivityCell from './MqttRelayActivityCell.vue'
import MqttRelayEditor from './MqttRelayEditor.vue'

const state = useConsole()
const compact = useCompactContent()
const canManage = computed(() => state.can('mqttRelays.manage'))
const search = ref('')
const page = ref(1)
const pageSize = ref<number>(listPageSizes[0])
const total = ref(0)
const rows = ref<MqttRelay[]>([])
const loading = ref(false)
const error = ref('')
const action = ref('')
const revision = ref(0)
const backgroundRevision = ref(0)
const editor = ref<{ relay?: MqttRelay; readonly: boolean }>()
const lifetime = new AbortController()
let refreshTimer: number | undefined
onMounted(() => {
  refreshTimer = window.setInterval(() => {
    if (!document.hidden && !editor.value && !loading.value && !action.value) backgroundRevision.value++
  }, 15_000)
})
onBeforeUnmount(() => {
  window.clearInterval(refreshTimer)
  lifetime.abort()
})

function setPage(next: number, size: number) {
  page.value = size === pageSize.value ? next : 1
  pageSize.value = size
}

watch(search, () => { page.value = 1 })
watch(canManage, allowed => { if (!allowed && !editor.value?.readonly) editor.value = undefined })
watch([search, page, pageSize, revision, () => state.account?.username, backgroundRevision], (currentQuery, previous, cleanup) => {
  const [keyword, current, size] = currentQuery
  const background = previous?.[5] !== currentQuery[5] && currentQuery.slice(0, 5).every((value, index) => value === previous?.[index])
  const request = new AbortController()
  loading.value = !background
  error.value = ''
  const timer = window.setTimeout(async () => {
    try {
      const result = await mqttRelays(current, size, keyword.trim(), request.signal)
      if (request.signal.aborted) return
      total.value = result.total
      const lastPage = Math.max(1, Math.ceil(result.total / size))
      if (current > lastPage) page.value = lastPage
      else rows.value = result.items
    } catch (reason) {
      if (!request.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '加载 MQTT 中继列表失败'
    } finally {
      if (!request.signal.aborted) loading.value = false
    }
  }, previous?.[0] !== undefined && previous[0] !== keyword ? 220 : 0)
  cleanup(() => {
    window.clearTimeout(timer)
    request.abort()
  })
}, { immediate: true })

watch(() => state.account?.username, () => {
  editor.value = undefined
  rows.value = []
  total.value = 0
  page.value = 1
})

function saved() {
  message.success(editor.value?.relay ? 'MQTT 中继已更新' : 'MQTT 中继已添加')
  editor.value = undefined
  revision.value++
}

function confirmDelete(relay: MqttRelay) {
  if (!canManage.value || relay.source !== 'managed' || action.value) return
  Modal.confirm({
    title: '删除 MQTT 中继？',
    content: `将删除「${relay.label}」。正在被客户端使用的中继需先解除关联。`,
    okText: '删除',
    cancelText: '取消',
    okButtonProps: { danger: true },
    async onOk() {
      action.value = relay.id
      try {
        await deleteMqttRelay(relay.id, lifetime.signal)
        if (!lifetime.signal.aborted) {
          message.success('MQTT 中继已删除')
          revision.value++
        }
      } catch (reason) {
        if (!lifetime.signal.aborted) message.error(reason instanceof ApiError ? reason.message : '删除 MQTT 中继失败')
      } finally {
        action.value = ''
      }
    },
  })
}
</script>

<template>
  <section class="table-panel" aria-label="中继 MQTT">
    <div class="relay-toolbar">
      <a-input-search v-model:value="search" aria-label="搜索 MQTT 中继" placeholder="搜索名称、Broker 地址或主题"
        :maxlength="128" allow-clear />
      <a-button :loading="loading" @click="revision++">刷新</a-button>
      <a-button v-if="canManage" type="primary" class="relay-add" @click="editor = { readonly: false }">添加 MQTT 中继</a-button>
    </div>
    <a-alert v-if="error" type="error" show-icon :message="error" />
    <business-table :data="rows" :loading="loading" stripe :row-config="{ keyField: 'id' }"
      :empty-text="search ? '暂无匹配的 MQTT 中继' : '暂无 MQTT 中继'" :first-row="(page - 1) * pageSize">
      <vxe-column field="label" title="名称" :min-width="compact ? 160 : 190" class-name="wrap-table-cell">
        <template #default="{ row }">
          <strong>{{ row.label }}</strong>
          <div v-if="compact" class="relay-secondary">{{ brokerAddress(row.host, row.port) }} · {{ securityLabel(row.security) }}</div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" title="Broker 地址" min-width="180" class-name="wrap-table-cell">
        <template #default="{ row }">
          {{ brokerAddress(row.host, row.port) }}
          <div class="relay-secondary">{{ securityLabel(row.security) }}</div>
        </template>
      </vxe-column>
      <vxe-column v-if="!compact" field="namespace" title="主题命名空间" min-width="130" class-name="wrap-table-cell" />
      <vxe-column v-if="!compact" title="认证" width="130">
        <template #default="{ row }">{{ row.allow_shared ? '允许共用' : '独立认证' }}</template>
      </vxe-column>
      <vxe-column v-if="!compact" title="配置状态" width="96">
        <template #default="{ row }">
          <a-tag :color="row.enabled ? 'success' : undefined">{{ row.enabled ? '启用' : '停用' }}</a-tag>
        </template>
      </vxe-column>
      <vxe-column title="运行状态" :min-width="compact ? 198 : 255" class-name="wrap-table-cell">
        <template #default="{ row }"><MqttRelayActivityCell :relay="row" /></template>
      </vxe-column>
      <vxe-column title="操作" :width="canManage ? 136 : 76" fixed="right" align="center">
        <template #default="{ row }">
          <div class="relay-actions">
            <a-button v-if="canManage && row.source === 'managed'" size="small" type="text" :disabled="Boolean(action)"
              :aria-label="`编辑 MQTT 中继 ${row.label}`" @click="editor = { relay: row, readonly: false }">编辑</a-button>
            <a-button v-else size="small" type="text" :aria-label="`查看 MQTT 中继 ${row.label}`"
              @click="editor = { relay: row, readonly: true }">详情</a-button>
            <a-button v-if="canManage && row.source === 'managed'" size="small" type="text" danger :loading="action === row.id"
              :disabled="Boolean(action)" :aria-label="`删除 MQTT 中继 ${row.label}`" @click="confirmDelete(row)">删除</a-button>
          </div>
        </template>
      </vxe-column>
    </business-table>
    <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    <MqttRelayEditor v-if="editor" :relay="editor.relay" :readonly="editor.readonly" @close="editor = undefined" @saved="saved" />
  </section>
</template>

<style scoped>
.relay-toolbar { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block-end: 12px; }
.relay-toolbar :deep(.ant-input-search) { flex: 1 1 180px; max-inline-size: 360px; }
.relay-add { margin-inline-start: auto; }
.relay-actions { display: flex; justify-content: center; gap: 2px; }
.relay-secondary { color: var(--console-muted); font-size: 12px; }
@media (max-width: 480px) { .relay-add { margin-inline-start: 0; } }
</style>
