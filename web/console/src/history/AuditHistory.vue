<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { TabPane, Tabs } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListCursorPagination from '../lists/ListCursorPagination.vue'
import { listPageSizes, matchesKeyword } from '../lists/useListPage'
import HistoryRecords from './HistoryRecords.vue'
import HistoryTimestamp from './HistoryTimestamp.vue'
import { auditPage, type AuditCategory, type AuditCursor, type AuditPage, type AuditRow } from './api'

const categories = [
  { label: '登录记录', value: 'login' },
  { label: '设备连接', value: 'connection' },
  { label: '管理操作', value: 'operation' },
  { label: '通知记录', value: 'notification' },
]
const actionNames: Record<string, string> = {
  success: '登录成功', failure: '登录失败', connect: '建立连接', disconnect: '断开连接',
  update_job: '更新任务', run_job: '运行任务', mapping_bandwidth_saved: '修改映射限速',
  mapping_bw_saved: '修改映射限速', device_bw_saved: '修改设备默认限速',
  mapping_quota_saved: '修改映射流量配额',
  save_private_grant: '签发临时私有访问授权',
  revoke_private_grant: '撤销临时私有访问授权',
  native_group_saved: '修改原生负载组',
  protocol_label_save: '修改协议显示名称', protocol_label_reset: '恢复协议内置名称',
  account_enabled: '恢复账号', account_disabled: '停用账号',
  account_role_updated: '修改账号角色', account_password_reset: '重置账号密码',
  device_enabled: '恢复设备接入', device_disabled: '暂停设备接入',
  device_key_revealed: '查看设备 key', device_key_issue: '通过设备 key 签发证书',
  mapping_creation_delegate: '委托新建映射', mapping_creation_revoke: '撤销映射委托',
  mapping_delegate: '委托映射配置', mapping_reclaim: '收回映射配置', mapping_local_publish: '提供端发布映射',
  recovered: '数据库恢复',
}
const reasons: Record<string, string> = {
  authenticated: '认证通过', invalid_credentials: '认证失败', rate_limited: '已限频',
  session_limit: '会话数达到上限', peer_closed: '对端关闭', replaced: '会话被替换',
  service_stopped: '服务停止', certificate_expired: '证书过期', connection_error: '连接异常',
  saved: '已保存', succeeded: '已完成', success: '成功', failed: '失败',
  enabled: '已启用', disabled: '已停用',
  non_persistent_notification_attempted: '已尝试发送非持久化通知',
}
const selected = ref<AuditCategory>('login')
const displayed = ref<AuditCategory>('login')
const keyword = ref('')
const activeKeyword = ref('')
const pageSize = ref<number>(listPageSizes[0])
const page = ref<AuditPage>()
const cursors = ref<(AuditCursor | undefined)[]>([undefined])
const index = ref(0)
const busy = ref(false)
const error = ref('')
const details = ref<AuditRow>()
const hasContext = computed(() => displayed.value === 'connection')
const lifecycle = new AbortController()

async function load(category: AuditCategory, target: number, cursor: AuditCursor | undefined, size: number, query: string) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const codes = query ? [...new Set([...Object.entries(actionNames), ...Object.entries(reasons)]
      .filter(([, label]) => matchesKeyword(query, label)).map(([code]) => code))] : []
    let result = await auditPage(category, size, query, codes, cursor, lifecycle.signal)
    if (target > 0 && !result.rows.length) {
      result = await auditPage(category, size, query, codes, undefined, lifecycle.signal)
      target = 0
    }
    if (!target) cursors.value = [undefined]
    else cursors.value[target] = cursor
    page.value = result
    displayed.value = category
    activeKeyword.value = query
    pageSize.value = size
    index.value = target
  } catch (reason) {
    if (!lifecycle.signal.aborted) {
      selected.value = displayed.value
      error.value = reason instanceof Error ? reason.message : '审计记录查询失败'
    }
  } finally {
    busy.value = false
  }
}

function search() {
  void load(selected.value, 0, undefined, pageSize.value, keyword.value.trim())
}

function refresh() {
  void load(displayed.value, index.value, cursors.value[index.value], pageSize.value, activeKeyword.value)
}

function resize(size: number) {
  void load(displayed.value, 0, undefined, size, activeKeyword.value)
}

function move(direction: -1 | 1) {
  const target = index.value + direction
  if (direction < 0 && target >= 0) {
    void load(displayed.value, target, cursors.value[target], pageSize.value, activeKeyword.value)
    return
  }
  const last = page.value?.rows.at(-1)
  if (direction > 0 && last && page.value?.has_more) {
    void load(displayed.value, target, { before: last.happened_at, cursor: last.id }, pageSize.value, activeKeyword.value)
  }
}

onMounted(search)
onUnmounted(() => lifecycle.abort())
</script>

<template>
  <section class="table-panel" :aria-busy="busy">
    <a-alert v-if="error" :message="error" show-icon type="error" />
    <div class="toolbar">
      <a-input-search v-model:value="keyword" aria-label="搜索审计记录" placeholder="搜索账号、对象、来源或结果" :maxlength="96"
        allow-clear :disabled="busy" @search="search" />
      <a-select v-model:value="selected" aria-label="审计类别" :options="categories" :disabled="busy" @change="search" />
      <a-button :loading="busy" @click="refresh">刷新</a-button>
    </div>
    <HistoryRecords :items="page?.rows ?? []" :row-key="row => row.id" :loading="busy" empty="暂无审计记录" :table-min-width="900">
      <template #table>
        <business-table :data="page?.rows ?? []" :loading="busy" :row-config="{ keyField: 'id' }"
          empty-text="暂无审计记录" :first-row="index * pageSize" custom-selection>
          <vxe-column title="时间" min-width="156"><template #default="{ row }"><HistoryTimestamp :value="row.happened_at" /></template></vxe-column>
          <vxe-column field="owner" title="账号" min-width="90" />
          <vxe-column title="动作" min-width="112"><template #default="{ row }">{{ actionNames[row.action] ?? row.action }}</template></vxe-column>
          <vxe-column field="subject" title="对象" min-width="140" />
          <vxe-column field="source_addr" title="来源" min-width="130" />
          <vxe-column title="结果" min-width="125"><template #default="{ row }">{{ reasons[row.reason] ?? row.reason }}</template></vxe-column>
          <vxe-column title="操作" width="78"><template #default="{ row }"><a-button type="link" size="small" @click="details = row">详情</a-button></template></vxe-column>
        </business-table>
      </template>
      <template #record="{ row }">
        <div class="history-record-header">
          <strong>{{ actionNames[row.action] ?? row.action }}</strong>
          <a-button type="link" size="small" @click="details = row">详情</a-button>
        </div>
        <dl class="history-record-fields">
          <div><dt>时间</dt><dd><HistoryTimestamp :value="row.happened_at" /></dd></div>
          <div><dt>账号</dt><dd>{{ row.owner || '—' }}</dd></div>
          <div class="history-record-full"><dt>对象</dt><dd>{{ row.subject || '—' }}</dd></div>
          <div><dt>来源</dt><dd>{{ row.source_addr || '—' }}</dd></div>
          <div><dt>结果</dt><dd>{{ reasons[row.reason] ?? row.reason }}</dd></div>
        </dl>
      </template>
    </HistoryRecords>
    <ListCursorPagination :page="index + 1" :page-size="pageSize" :count="page?.rows.length ?? 0"
      :has-next="Boolean(page?.has_more)" :disabled="busy" @move="move" @resize="resize" />
    <BusinessDrawer v-if="details" modal title="审计详情" @close="details = undefined">
      <template #summary>
        <a-descriptions :column="1" size="small">
          <a-descriptions-item label="动作">{{ actionNames[details.action] ?? details.action }}</a-descriptions-item>
          <a-descriptions-item label="时间"><HistoryTimestamp :value="details.happened_at" /></a-descriptions-item>
          <a-descriptions-item label="结果">{{ reasons[details.reason] ?? details.reason }}</a-descriptions-item>
        </a-descriptions>
      </template>
      <Tabs>
        <TabPane key="event" tab="事件信息">
          <a-descriptions :column="1" size="small" bordered>
            <a-descriptions-item label="审计 ID">{{ details.id }}</a-descriptions-item>
            <a-descriptions-item label="账号">{{ details.owner || '—' }}</a-descriptions-item>
            <a-descriptions-item label="对象">{{ details.subject || '—' }}</a-descriptions-item>
            <a-descriptions-item label="来源">{{ details.source_addr || '—' }}</a-descriptions-item>
          </a-descriptions>
        </TabPane>
        <TabPane v-if="hasContext" key="connection" tab="连接信息">
          <a-descriptions :column="1" size="small" bordered>
            <a-descriptions-item label="连接代次">{{ details.generation || '—' }}</a-descriptions-item>
            <a-descriptions-item label="协议版本">{{ details.protocol_version || '—' }}</a-descriptions-item>
          </a-descriptions>
        </TabPane>
      </Tabs>
    </BusinessDrawer>
  </section>
</template>

<style scoped>
.toolbar { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block-end: 14px; }
.toolbar .ant-select { flex: 1 1 160px; max-inline-size: 240px; min-inline-size: 0; }
.toolbar .ant-input-search { flex: 1 1 228px; max-inline-size: 320px; min-inline-size: 0; }
.ant-alert { margin-bottom: 12px; }
:deep(.ant-descriptions-item-content), strong { overflow-wrap: anywhere; white-space: pre-wrap; }
</style>
