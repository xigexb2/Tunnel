<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useCompactContent } from '../layout/useCompactContent'
import { listPageSizes, matchesKeyword } from '../lists/useListPage'
import { auditPage, dateTime, type AuditCategory, type AuditCursor, type AuditPage, type AuditRow } from './api'

const compact = useCompactContent()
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
const sizes = listPageSizes.map(value => ({ value, label: value + ' 条/页' }))
const page = ref<AuditPage>()
const cursors = ref<(AuditCursor | undefined)[]>([undefined])
const index = ref(0)
const busy = ref(false)
const error = ref('')
const details = ref<AuditRow>()
const hasContext = computed(() => displayed.value === 'connection')

async function load(category = selected.value, target = 0, cursor?: AuditCursor, size = pageSize.value, query = keyword.value.trim()) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const codes = query ? [...new Set([...Object.entries(actionNames), ...Object.entries(reasons)]
      .filter(([, label]) => matchesKeyword(query, label)).map(([code]) => code))] : []
    const result = await auditPage(category, size, query, codes, cursor)
    if (!target) cursors.value = [undefined]
    else cursors.value[target] = cursor
    page.value = result
    displayed.value = category
    activeKeyword.value = query
    pageSize.value = size
    index.value = target
  } catch (reason) {
    selected.value = displayed.value
    error.value = reason instanceof Error ? reason.message : '审计记录查询失败'
  } finally {
    busy.value = false
  }
}

function next() {
  const last = page.value?.rows.at(-1)
  if (last) void load(displayed.value, index.value + 1, { before: last.happened_at, cursor: last.id }, pageSize.value, activeKeyword.value)
}

onMounted(() => load())
</script>

<template>
  <section class="table-panel" :aria-busy="busy">
    <a-alert v-if="error" :message="error" show-icon type="error" />
    <div class="toolbar">
      <a-input-search v-model:value="keyword" aria-label="搜索审计记录" placeholder="搜索账号、对象、来源或结果" :maxlength="96"
        allow-clear :disabled="busy" @search="load()" />
      <a-select v-model:value="selected" aria-label="审计类别" :options="categories" :disabled="busy" @change="load()" />
      <a-button :loading="busy" @click="load()">刷新</a-button>
    </div>
    <template v-if="compact">
      <a-spin v-if="busy && !page" />
      <ul v-else-if="page?.rows.length" class="compact-list">
        <li v-for="row in page.rows" :key="row.id" class="compact-card">
          <h2 class="compact-card__title">{{ actionNames[row.action] ?? row.action }}</h2>
          <p class="compact-card__description">{{ dateTime(row.happened_at) }}</p>
          <dl class="compact-card__facts">
            <div><dt>账号</dt><dd>{{ row.owner || '—' }}</dd></div>
            <div><dt>对象</dt><dd>{{ row.subject || '—' }}</dd></div>
            <div><dt>来源</dt><dd>{{ row.source_addr || '—' }}</dd></div>
            <div><dt>结果</dt><dd>{{ reasons[row.reason] ?? row.reason }}</dd></div>
          </dl>
          <div class="compact-card__actions">
            <a-button type="link" @click="details = row">查看详情</a-button>
          </div>
        </li>
      </ul>
      <p v-else class="compact-empty">暂无审计记录</p>
    </template>
    <vxe-table v-else :data="page?.rows ?? []" :loading="busy" :row-config="{ keyField: 'id' }" empty-text="暂无审计记录">
      <vxe-column title="时间" min-width="180"><template #default="{ row }">{{ dateTime(row.happened_at) }}</template></vxe-column>
      <vxe-column field="owner" title="账号" min-width="102" show-overflow />
      <vxe-column title="动作" min-width="112"><template #default="{ row }">{{ actionNames[row.action] ?? row.action }}</template></vxe-column>
      <vxe-column field="subject" title="对象" min-width="145" show-overflow />
      <vxe-column field="source_addr" title="来源" min-width="140" show-overflow />
      <vxe-column title="结果" min-width="130" show-overflow><template #default="{ row }">{{ reasons[row.reason] ?? row.reason }}</template></vxe-column>
      <vxe-column title="明细" width="76"><template #default="{ row }"><a-button type="link" @click="details = row">查看</a-button></template></vxe-column>
    </vxe-table>
    <a-space class="pager" wrap>
      <a-select :value="pageSize" :options="sizes" aria-label="每页条数" :disabled="busy"
        @change="(size: unknown) => load(displayed, 0, undefined, Number(size), activeKeyword)" />
      <a-button :disabled="busy || index === 0" @click="load(displayed, index - 1, cursors[index - 1], pageSize, activeKeyword)">上一页</a-button>
      <span role="status">第 {{ index + 1 }} 页</span>
      <a-button :disabled="busy || !page?.has_more" @click="next">下一页</a-button>
    </a-space>
    <a-modal :open="Boolean(details)" title="审计详情" :footer="null" @cancel="details = undefined">
      <a-descriptions v-if="details" :column="1" size="small" bordered>
        <a-descriptions-item label="时间">{{ dateTime(details.happened_at) }}</a-descriptions-item>
        <a-descriptions-item label="账号">{{ details.owner || '—' }}</a-descriptions-item>
        <a-descriptions-item label="对象">{{ details.subject || '—' }}</a-descriptions-item>
        <a-descriptions-item label="来源">{{ details.source_addr || '—' }}</a-descriptions-item>
        <a-descriptions-item label="结果">{{ reasons[details.reason] ?? details.reason }}</a-descriptions-item>
        <a-descriptions-item v-if="hasContext" label="连接代次">{{ details.generation || '—' }}</a-descriptions-item>
        <a-descriptions-item v-if="hasContext" label="协议版本">{{ details.protocol_version || '—' }}</a-descriptions-item>
      </a-descriptions>
    </a-modal>
  </section>
</template>

<style scoped>
.toolbar { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-block-end: 14px; }
.toolbar .ant-select { flex: 1 1 160px; max-inline-size: 240px; min-inline-size: 0; }
.toolbar .ant-input-search { flex: 1 1 228px; max-inline-size: 320px; min-inline-size: 0; }
.pager { margin-top: 14px; }
.ant-alert { margin-bottom: 12px; }
:deep(.ant-descriptions-item-content) { overflow-wrap: anywhere; }
</style>
