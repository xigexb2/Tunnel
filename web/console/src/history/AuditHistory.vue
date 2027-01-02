<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { TabPane, Tabs } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListCursorPagination from '../lists/ListCursorPagination.vue'
import { listPageSizes, matchesKeyword } from '../lists/useListPage'
import HistoryRecords from './HistoryRecords.vue'
import HistoryTimestamp from './HistoryTimestamp.vue'
import { ApiError } from '../api'
import { auditPage, type AuditCategory, type AuditCursor, type AuditPage, type AuditRow } from './api'
import { getEndpoints } from '../endpoints/api'

const categories = [
  { label: '登录记录', value: 'login' },
  { label: '客户端连接', value: 'connection' },
  { label: '管理操作', value: 'operation' },
  { label: '通知记录', value: 'notification' },
]
const actionNames: Record<string, string> = {
  success: '登录成功', failure: '登录失败', connect: '建立连接', disconnect: '断开连接',
  update_job: '更新任务', run_job: '运行任务', mapping_bandwidth_saved: '修改映射限速',
  mapping_bw_saved: '修改映射限速', device_bw_saved: '修改客户端默认限速',
  mapping_quota_saved: '修改映射流量配额',
  save_private_grant: '授予临时私有访问权限',
  revoke_private_grant: '撤销临时私有访问授权',
  native_group_saved: '修改原生负载组',
  protocol_label_save: '修改协议显示名称', protocol_label_reset: '恢复协议内置名称',
  account_enabled: '恢复账号', account_disabled: '停用账号',
  account_role_updated: '修改账号角色', account_password_reset: '重置账号密码',
  client_waf_enabled: '启用客户端 WAF', client_waf_disabled: '关闭客户端 WAF', endpoint_waf_enabled: '启用 Endpoint WAF', endpoint_waf_disabled: '关闭 Endpoint WAF',
  device_enabled: '恢复客户端接入', device_disabled: '暂停客户端接入',
  device_key_revealed: '查看客户端密钥', device_key_issue: '使用客户端密钥申请证书',
  device_key_updated: '修改客户端密钥', device_renamed: '修改客户端名称',
  client_certificate_downloaded: '下载客户端证书',
  download_public_certificate: '下载SSL证书和私钥',
  download_domain_fullchain: '下载当前域名证书链',
  download_domain_private_key: '下载当前域名私钥',
  download_historical_fullchain: '下载历史域名证书链',
  download_historical_private_key: '下载历史域名私钥',
  client_certificate_recovery_downloaded: '下载设备证书恢复包',
  mapping_creation_delegate: '委托新建映射', mapping_creation_revoke: '撤销映射委托',
  mapping_delegate: '委托映射配置', mapping_reclaim: '收回映射配置', mapping_local_publish: '提供端发布映射',
  recovered: '数据库恢复',
  create: '新建', update: '更新', delete: '删除', renew: '续签', upload: '上传', schedule: '安排续签',
  clear: '清除', lock: '封禁', release: '解除封禁', reload: '重新加载网关证书',
  device_deleted: '删除客户端', device_extensions_saved: '保存客户端扩展配置',
  device_rotate: '轮换客户端证书', device_rotate_policy: '设置客户端证书轮换规则', device_revoked: '吊销客户端证书',
  visitor_access_saved: '保存访问授权', revoke_visitor_grant: '撤销访问授权',
  create_private: '创建私有映射', rotate_private: '轮换私有访问凭据',
  mapping_apply: '应用映射配置', mapping_plan_apply: '应用映射配置方案',
  ssh_identity_saved: '保存 SSH 网关授权', ssh_identity_revoked: '撤销 SSH 网关授权',
  update_system_log_settings: '更新系统日志设置', clear_system_logs: '清理系统日志',
  update_role_permissions: '更新角色权限',
  create_download_proxy: '新建系统代理', update_download_proxy: '更新系统代理', delete_download_proxy: '删除系统代理',
  import_download_proxies: '导入系统代理', test_download_proxy: '测试系统代理', check_download_proxy_quality: '检测系统代理质量',
  device_login_hook: '客户端登录插件', heartbeat_hook: '客户端心跳插件', work_connection_hook: '工作连接插件',
  new_proxy_hook: '新建映射插件', new_user_connection_hook: '访问连接插件', close_proxy_hook: '映射关闭插件',
  security_group_add: '新增安全组', security_group_edit: '编辑安全组', security_group_stop: '停用安全组',
  security_group_del: '删除安全组', security_group_replace: '替换安全组',
  security_group_bind: '绑定安全组', security_group_free: '解绑安全组',
  endpoint_created: '新建 Endpoint', endpoint_updated: '更新 Endpoint', endpoint_deleted: '删除 Endpoint',
  endpoint_draining: '排空 Endpoint', endpoint_connected: 'Endpoint 建立连接', endpoint_disconnected: 'Endpoint 断开连接',
  endpoint_security_groups_saved: '保存 Endpoint 安全组', endpoint_security_groups_cleared: '清除 Endpoint 安全组',
}
const reasons: Record<string, string> = {
  authenticated: '认证通过', invalid_credentials: '认证失败', rate_limited: '已限频',
  session_limit: '会话数达到上限', peer_closed: '对端已断开', replaced: '已由新连接接替',
  service_stopped: '服务停止', certificate_expired: '证书过期', connection_error: '连接异常',
  saved: '已保存', deleted: '已删除', draining: '已进入排空', succeeded: '已完成', success: '成功', failed: '失败',
  enabled: '已启用', disabled: '已停用',
  non_persistent_notification_attempted: '尝试发送临时通知',
  captcha_required: '需要验证码', login_ip_locked: '登录来源 IP 已封禁', role_disabled: '用户角色已禁用',
  two_factor_required: '需要双因素验证码', two_factor_invalid: '双因素验证码未通过',
  certificate_revoked: '证书已吊销', heartbeat_timeout: '心跳超时', heartbeat_hook: '客户端心跳插件结束了连接',
  certificate_issued: '证书已签发', certificate_active: '证书已生效', emergency: '紧急吊销',
  cancelled: '已取消', manual: '手动轮换', automatic: '自动轮换', device_key: '使用客户端密钥轮换',
  public_domain: '公网域名', public_domain_certificate: '公网域名证书', public_domain_renewal: '公网域名续签策略',
  acme_settings: '全局签发机构设置',
  login_security_policy: '登录安全策略', login_security_attempts: '登录失败记录', login_security_ban: '登录 IP 封禁', login_security_ban_rule: '登录封禁规则',
  requested: '已发起', loaded: '证书已加载', generation_changed: '证书代次已变更',
  reload_busy: '证书正在重新加载', source_unavailable: '证书来源不可用', candidate_invalid: '待加载证书无效',
  hook_busy: '插件繁忙', hook_timeout: '插件响应超时', hook_unavailable: '插件不可用',
  hook_invalid_response: '插件返回无效结果', hook_denied: '插件拒绝', operation_missing: '缺少关联操作',
  delivered: '已送达',
}

function auditAction(action: string) {
  if (!action) return '—'
  return Object.hasOwn(actionNames, action) ? actionNames[action] : '未知操作'
}

function auditResult({ action, reason }: AuditRow) {
  if (!reason) return '—'
  if (Object.hasOwn(reasons, reason)) return reasons[reason]
  if (action === 'security_group_stop' && /^bindings=\d+$/.test(reason)) {
    return `已停用，关联 ${reason.slice('bindings='.length)} 条映射`
  }
  if (action === 'security_group_replace') {
    const replacement = /^to=[\w-]+,n=(\d+)$/.exec(reason)
    if (replacement) return `已替换，涉及 ${replacement[1]} 条映射`
  }
  if (action === 'security_group_bind' || action === 'security_group_free') return `安全组 ${reason}`
  return /\p{Script=Han}/u.test(reason) ? reason : '未知结果'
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
const endpoint = ref<string>()
const endpointOptions = ref<{ label: string; value: string }[]>([])

function auditSubject(row: AuditRow) {
  if (!row.action.startsWith('endpoint_')) return row.subject
  const endpoint = endpointOptions.value.find(option => option.value === row.subject)
  return endpoint ? `${endpoint.label}（${row.subject}）` : `Endpoint ${row.subject}`
}

async function load(category: AuditCategory, target: number, cursor: AuditCursor | undefined, size: number, query: string, endpointId = endpoint.value) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const codes = query ? [...new Set([...Object.entries(actionNames), ...Object.entries(reasons)]
      .filter(([, label]) => matchesKeyword(query, label)).map(([code]) => code))] : []
    let result = await auditPage(category, size, query, codes, endpointId, cursor, lifecycle.signal)
    if (target > 0 && !result.rows.length) {
      result = await auditPage(category, size, query, codes, endpointId, undefined, lifecycle.signal)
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
      error.value = reason instanceof ApiError ? reason.message : '审计记录查询失败'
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
onMounted(() => {
  void getEndpoints().then(response => {
    endpointOptions.value = response.endpoints.map(item => ({
      label: `${item.name}（${item.address}，${item.status === 'online' ? '在线' : '离线'}）`, value: item.id,
    }))
  }).catch(() => undefined)
})
onUnmounted(() => lifecycle.abort())
</script>

<template>
  <section class="table-panel" :aria-busy="busy">
    <a-alert v-if="error" :message="error" show-icon type="error" />
    <div class="toolbar">
      <a-input-search v-model:value="keyword" aria-label="搜索审计记录" placeholder="搜索账号、对象、来源或结果" :maxlength="96"
        allow-clear :disabled="busy" @search="search" />
      <a-select v-model:value="selected" aria-label="审计类别" :options="categories" :disabled="busy" @change="search" />
      <a-select v-model:value="endpoint" aria-label="Endpoint 筛选" :options="endpointOptions" allow-clear
        placeholder="全部 Endpoint" :disabled="busy" show-search option-filter-prop="label" @change="search" />
      <a-button :loading="busy" @click="refresh">刷新</a-button>
    </div>
    <HistoryRecords :items="page?.rows ?? []" :row-key="row => row.id" :loading="busy" empty="暂无审计记录" :table-min-width="900">
      <template #table>
        <business-table :data="page?.rows ?? []" :loading="busy" :row-config="{ keyField: 'id' }"
          empty-text="暂无审计记录" :first-row="index * pageSize" custom-selection>
          <vxe-column title="时间" min-width="156"><template #default="{ row }"><HistoryTimestamp :value="row.happened_at" /></template></vxe-column>
          <vxe-column field="owner" title="账号" min-width="90" />
          <vxe-column title="动作" min-width="112"><template #default="{ row }">{{ auditAction(row.action) }}</template></vxe-column>
          <vxe-column title="对象" min-width="220"><template #default="{ row }">{{ auditSubject(row) }}</template></vxe-column>
          <vxe-column field="source_addr" title="来源" min-width="130" />
          <vxe-column title="结果" min-width="125"><template #default="{ row }">{{ auditResult(row) }}</template></vxe-column>
          <vxe-column title="操作" width="78"><template #default="{ row }"><a-button type="link" size="small" @click="details = row">详情</a-button></template></vxe-column>
        </business-table>
      </template>
      <template #record="{ row }">
        <div class="history-record-header">
          <strong>{{ auditAction(row.action) }}</strong>
          <a-button type="link" size="small" @click="details = row">详情</a-button>
        </div>
        <dl class="history-record-fields">
          <div><dt>时间</dt><dd><HistoryTimestamp :value="row.happened_at" /></dd></div>
          <div><dt>账号</dt><dd>{{ row.owner || '—' }}</dd></div>
          <div class="history-record-full"><dt>对象</dt><dd>{{ auditSubject(row) || '—' }}</dd></div>
          <div><dt>来源</dt><dd>{{ row.source_addr || '—' }}</dd></div>
          <div><dt>结果</dt><dd>{{ auditResult(row) }}</dd></div>
        </dl>
      </template>
    </HistoryRecords>
    <ListCursorPagination :page="index + 1" :page-size="pageSize" :count="page?.rows.length ?? 0"
      :has-next="Boolean(page?.has_more)" :disabled="busy" @move="move" @resize="resize" />
    <BusinessDrawer v-if="details" modal title="审计详情" @close="details = undefined">
      <template #summary>
        <a-descriptions :column="1" size="small">
          <a-descriptions-item label="动作">{{ auditAction(details.action) }}</a-descriptions-item>
          <a-descriptions-item label="时间"><HistoryTimestamp :value="details.happened_at" /></a-descriptions-item>
          <a-descriptions-item label="结果">{{ auditResult(details) }}</a-descriptions-item>
        </a-descriptions>
      </template>
      <Tabs>
        <TabPane key="event" tab="事件信息">
          <a-descriptions :column="1" size="small" bordered>
            <a-descriptions-item label="审计 ID">{{ details.id }}</a-descriptions-item>
            <a-descriptions-item label="账号">{{ details.owner || '—' }}</a-descriptions-item>
            <a-descriptions-item label="对象">{{ auditSubject(details) || '—' }}</a-descriptions-item>
            <a-descriptions-item label="来源">{{ details.source_addr || '—' }}</a-descriptions-item>
          </a-descriptions>
        </TabPane>
        <TabPane v-if="hasContext" key="connection" tab="连接信息">
          <a-descriptions :column="1" size="small" bordered>
            <a-descriptions-item label="连接代次">{{ details.generation || '—' }}</a-descriptions-item>
            <a-descriptions-item label="协议版本">{{ details.protocol_version || '—' }}</a-descriptions-item>
          </a-descriptions>
        </TabPane>
        <TabPane key="raw" tab="原始记录">
          <a-descriptions :column="1" size="small" bordered>
            <a-descriptions-item label="动作代码"><code>{{ details.action || '—' }}</code></a-descriptions-item>
            <a-descriptions-item label="原始结果"><code>{{ details.reason || '—' }}</code></a-descriptions-item>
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
