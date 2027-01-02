<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, ref } from 'vue'
import { message, Modal } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
const SecurityBindingEditor = defineAsyncComponent(() => import('../ingress/SecurityBindingEditor.vue'))
const EndpointWafControl = defineAsyncComponent(() => import('./EndpointWafControl.vue'))
const EndpointDetailsDrawer = defineAsyncComponent(() => import('./EndpointDetailsDrawer.vue'))
import { useConsole } from '../store'
import { createEndpoint, deleteEndpoint, drainEndpoint, getEndpoints, updateEndpoint, type EndpointDraft, type EndpointNode } from './api'
const rows = ref<EndpointNode[]>([]); const loading = ref(false); const error = ref(''); const formError = ref(''); const open = ref(false); const editing = ref('');
const securityOpen = ref(false); const securityTarget = ref<EndpointNode>(); const securitySaving = ref(false); const securityDirty = ref(false)
const details = ref<EndpointNode>()
const wafSaving = ref(false)
const draft = ref<EndpointDraft>({ name: '', address: '', enabled: true })
const initialDraft = ref('')
const keyword = ref(''); const statusFilter = ref<'all' | 'online' | 'offline' | 'draining' | 'disabled'>('all')
const state = useConsole()
const canManageEndpoint = computed(() => state.can('endpoints.manage'))
// 后端按 endpoints.manage 或 security.manage 授权，前端保持同一权限判断，避免把自定义角色错误限制为管理员。
const canManageSecurity = computed(() => state.can('endpoints.manage') || state.can('security.manage'))
// Endpoint WAF 接口沿用客户端 WAF 的管理员限制，避免向普通角色展示必然返回 403 的开关。
const canManageWaf = computed(() => state.account?.role === 'admin' && state.can('security.manage'))
const filteredRows = computed(() => {
  const query = keyword.value.trim().toLowerCase()
  return rows.value.filter(row => {
    const matchesStatus = statusFilter.value === 'all' || (statusFilter.value === 'disabled' ? !row.enabled : row.status === statusFilter.value)
    const matchesKeyword = !query || [row.name, row.id, row.address, ...row.capabilities].some(value => value.toLowerCase().includes(query))
    return matchesStatus && matchesKeyword
  })
})
const draftDirty = computed(() => open.value && JSON.stringify(draft.value) !== initialDraft.value)
const statusOptions = [
  { label: '全部状态', value: 'all' }, { label: '在线', value: 'online' },
  { label: '离线', value: 'offline' }, { label: '排空中', value: 'draining' }, { label: '已停用', value: 'disabled' },
]
function statusLabel(row: EndpointNode) {
  if (!row.enabled) return '已停用'
  return row.status === 'online' ? '在线' : row.status === 'draining' ? '排空中' : '离线'
}
function statusColor(row: EndpointNode) {
  if (!row.enabled) return 'red'
  return row.status === 'online' ? 'green' : row.status === 'draining' ? 'orange' : 'default'
}
async function refresh() { loading.value = true; error.value = ''; try { rows.value = (await getEndpoints()).endpoints } catch (e) { error.value = e instanceof Error ? e.message : '加载 Endpoint 失败' } finally { loading.value = false } }
function edit(row?: EndpointNode) { formError.value = ''; editing.value = row?.id ?? ''; draft.value = { name: row?.name ?? '', address: row?.address ?? '', enabled: row?.enabled ?? true }; initialDraft.value = JSON.stringify(draft.value); open.value = true }
async function save() { formError.value = ''; const input = { name: draft.value.name.trim(), address: draft.value.address.trim(), enabled: draft.value.enabled }; if (!input.name || !input.address) { formError.value = '请填写名称和控制面地址'; return }; loading.value = true; try { if (editing.value) await updateEndpoint(editing.value, input); else { const created = await createEndpoint(input); Modal.info({ title: 'Endpoint 已注册', content: `请先复制登记密钥并写入 Endpoint 配置。后续可在详情的“Endpoint 密钥”页按权限重复查看和复制。\n\n${created.registration_key}`, okText: '我已保存' }) }; open.value = false; message.success('Endpoint 节点已保存'); await refresh() } catch (e) { formError.value = e instanceof Error ? e.message : '保存失败' } finally { loading.value = false } }
function remove(row: EndpointNode) { Modal.confirm({ title: `删除「${row.name}」？`, content: '只撤销登记，不删除节点本地密钥。仍被端口组、公网路由或安全组引用时会拒绝删除。', okType: 'danger', okText: '删除', cancelText: '取消', onOk: async () => { try { await deleteEndpoint(row.id); await refresh(); message.success('Endpoint 节点已删除') } catch (e) { const detail = e instanceof Error ? e.message : '删除失败'; error.value = detail; message.error(detail); throw e } } }) }
function drain(row: EndpointNode) { Modal.confirm({ title: `排空「${row.name}」？`, content: '排空后不再接收新连接，现有连接会按租约和业务策略处理。', okText: '开始排空', cancelText: '取消', onOk: async () => { try { await drainEndpoint(row.id); await refresh(); message.success('已请求排空') } catch (e) { const detail = e instanceof Error ? e.message : '排空失败'; error.value = detail; message.error(detail); throw e } } }) }
function openSecurity(row: EndpointNode) { securityTarget.value = row; securityDirty.value = false; securityOpen.value = true }
function openDetails(row: EndpointNode) { details.value = row }
function detailsChanged(endpoint: EndpointNode) {
  const index = rows.value.findIndex(row => row.id === endpoint.id)
  if (index >= 0) rows.value[index] = endpoint
  details.value = endpoint
}
onMounted(() => { void refresh() })
</script>
<template>
  <section class="table-panel endpoint-page" aria-label="Endpoint 节点"><a-alert v-if="error" :message="error" type="error" show-icon />
    <div class="toolbar"><div><h2>Endpoint 节点</h2><p>私钥和 root.pem 只在节点本地保存，服务端管理控制面登记与入口分配。</p></div><a-space wrap><a-button :loading="loading" @click="refresh">刷新</a-button><a-button v-if="canManageEndpoint" type="primary" @click="edit()">注册 Endpoint</a-button></a-space></div>
    <div class="filters"><a-input-search v-model:value="keyword" allow-clear placeholder="搜索名称、编号、地址或能力" aria-label="搜索 Endpoint"/><a-select v-model:value="statusFilter" :options="statusOptions" aria-label="筛选 Endpoint 状态"/></div>
    <div class="endpoint-table-wrap"><table><thead><tr><th>名称</th><th>控制面地址</th><th>状态</th><th>监听/连接</th><th>能力</th><th>操作</th></tr></thead><tbody><tr v-for="row in filteredRows" :key="row.id"><td><strong>{{ row.name }}</strong><br><code>{{ row.id }}</code></td><td><code>{{ row.address }}</code></td><td><a-tag :color="statusColor(row)">{{ statusLabel(row) }}</a-tag></td><td>{{ row.active_listeners }} / {{ row.active_connections }}</td><td>{{ row.capabilities?.join('、') || '等待连接' }}</td><td><a-space wrap><a-button type="link" size="small" @click="openDetails(row)">详情</a-button><a-button v-if="canManageEndpoint" type="link" size="small" @click="edit(row)">编辑</a-button><a-button v-if="canManageSecurity" type="link" size="small" @click="openSecurity(row)">安全组</a-button><a-button v-if="canManageEndpoint && row.status === 'online'" type="link" size="small" @click="drain(row)">排空</a-button><a-button v-if="canManageEndpoint" type="link" danger size="small" @click="remove(row)">删除</a-button></a-space></td></tr><tr v-if="!loading && !filteredRows.length"><td colspan="6" class="empty">{{ rows.length ? '没有匹配的 Endpoint' : '暂无 Endpoint 节点' }}</td></tr></tbody></table></div>
    <BusinessDrawer :open="open" :title="editing ? '编辑 Endpoint 节点' : '注册 Endpoint 节点'" :busy="loading || wafSaving" :dirty="draftDirty" @close="open = false"><a-alert v-if="formError" type="error" show-icon :message="formError"/><a-alert type="info" show-icon message="密钥可按权限重复查看" description="创建 Endpoint 时服务端生成登记密钥并加密保存。请将密钥写入 Endpoint 配置，后续可在 Endpoint 详情的密钥页显示、隐藏和复制。"/><a-form :model="draft" layout="vertical" @finish="save"><a-form-item label="节点名称" required><a-input v-model:value="draft.name" maxlength="120" show-count/></a-form-item><a-form-item label="控制面地址" required><a-input v-model:value="draft.address" maxlength="255" placeholder="例如 tls://server.example.com:9651"/></a-form-item><a-form-item label="接入开关" extra="关闭后拒绝将该 Endpoint 用于新的端口组和公网业务。"><a-switch v-model:checked="draft.enabled"/></a-form-item></a-form><EndpointWafControl v-if="editing && canManageWaf" :endpoint-id="editing" :can-manage="canManageWaf" :disabled="loading" @saving="wafSaving = $event" /><template #footer="{ requestClose }"><a-button @click="requestClose">取消</a-button><a-button type="primary" :loading="loading || wafSaving" @click="save">保存</a-button></template></BusinessDrawer>
    <BusinessDrawer v-if="securityOpen && securityTarget" :open="securityOpen" title="Endpoint 安全组" :description="securityTarget.name" :busy="securitySaving" :dirty="securityDirty" @close="securityOpen = false">
      <SecurityBindingEditor :key="securityTarget.id" resource="endpoint" :id="securityTarget.id" :can-bind="canManageSecurity" :can-configure="false" @saving="securitySaving = $event" @dirty="securityDirty = $event" />
    </BusinessDrawer>
    <EndpointDetailsDrawer v-if="details" :key="details.id" :endpoint="details" :can-manage="canManageEndpoint" @close="details = undefined" @changed="detailsChanged" />
  </section>
</template>
<style scoped>.endpoint-page{display:grid;gap:16px}.toolbar{display:flex;justify-content:space-between;gap:16px;align-items:flex-start}.toolbar h2{margin:0}.toolbar p{margin:4px 0;color:var(--console-muted)}.filters{display:flex;gap:8px;flex-wrap:wrap}.filters .ant-input-search{flex:1 1 260px;max-width:420px}.filters .ant-select{flex:0 1 160px}.endpoint-table-wrap{overflow-x:auto;border:1px solid var(--console-border);border-radius:8px}table{width:100%;min-width:920px;border-collapse:collapse}th,td{padding:11px;border-bottom:1px solid var(--console-border);text-align:start;vertical-align:top}th{background:var(--console-surface-muted);font-weight:600}code{overflow-wrap:anywhere}.empty{text-align:center;color:var(--console-muted);padding:32px}@media (max-width:640px){.toolbar{display:grid}.toolbar p{line-height:1.5}.filters{display:grid}.filters .ant-input-search,.filters .ant-select{max-width:none;width:100%}}</style>
