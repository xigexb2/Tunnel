<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, ref } from 'vue'
import { message, Modal } from 'ant-design-vue'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
const SecurityBindingEditor = defineAsyncComponent(() => import('../ingress/SecurityBindingEditor.vue'))
import { useConsole } from '../store'
import { createEndpoint, deleteEndpoint, drainEndpoint, getEndpoints, updateEndpoint, type EndpointDraft, type EndpointNode } from './api'
const rows = ref<EndpointNode[]>([]); const loading = ref(false); const error = ref(''); const open = ref(false); const editing = ref('');
const securityOpen = ref(false); const securityTarget = ref<EndpointNode>(); const securitySaving = ref(false); const securityDirty = ref(false)
const draft = ref<EndpointDraft>({ name: '', address: '', enabled: true })
const state = useConsole()
const canManageSecurity = computed(() => state.can('endpoints.manage') || state.can('security.manage'))
async function refresh() { loading.value = true; error.value = ''; try { rows.value = (await getEndpoints()).endpoints } catch (e) { error.value = e instanceof Error ? e.message : '加载 Endpoint 失败' } finally { loading.value = false } }
function edit(row?: EndpointNode) { editing.value = row?.id ?? ''; draft.value = { name: row?.name ?? '', address: row?.address ?? '', enabled: row?.enabled ?? true }; open.value = true }
async function save() { const input = { name: draft.value.name.trim(), address: draft.value.address.trim(), enabled: draft.value.enabled }; if (!input.name || !input.address) { error.value = '请填写名称和控制面地址'; return }; loading.value = true; try { if (editing.value) await updateEndpoint(editing.value, input); else await createEndpoint(input); open.value = false; message.success('Endpoint 节点已保存'); await refresh() } catch (e) { error.value = e instanceof Error ? e.message : '保存失败' } finally { loading.value = false } }
function remove(row: EndpointNode) { Modal.confirm({ title: `删除「${row.name}」？`, content: '只撤销登记，不删除节点本地密钥。', okType: 'danger', okText: '删除', cancelText: '取消', onOk: async () => { await deleteEndpoint(row.id); await refresh(); message.success('Endpoint 节点已删除') } }) }
function drain(row: EndpointNode) { Modal.confirm({ title: `排空「${row.name}」？`, content: '排空后不再接收新连接。', okText: '开始排空', cancelText: '取消', onOk: async () => { await drainEndpoint(row.id); await refresh(); message.success('已请求排空') } }) }
function openSecurity(row: EndpointNode) { securityTarget.value = row; securityDirty.value = false; securityOpen.value = true }
onMounted(() => { void refresh() })
</script>
<template>
  <section class="table-panel endpoint-page" aria-label="Endpoint 节点"><a-alert v-if="error" :message="error" type="error" show-icon />
    <div class="toolbar"><div><h2>Endpoint 节点</h2><p>私钥和 root.pen 只在节点本地保存，服务端管理控制面登记与入口分配。</p></div><a-space><a-button :loading="loading" @click="refresh">刷新</a-button><a-button type="primary" @click="edit()">注册 Endpoint</a-button></a-space></div>
    <table><thead><tr><th>名称</th><th>控制面地址</th><th>状态</th><th>能力</th><th>操作</th></tr></thead><tbody><tr v-for="row in rows" :key="row.id"><td>{{ row.name }}</td><td><code>{{ row.address }}</code></td><td><a-tag :color="row.enabled ? (row.status === 'online' ? 'green' : 'default') : 'red'">{{ row.enabled ? row.status : 'disabled' }}</a-tag></td><td>{{ row.capabilities?.join('、') || '等待连接' }}</td><td><a-space><a-button type="link" size="small" @click="edit(row)">编辑</a-button><a-button v-if="canManageSecurity" type="link" size="small" @click="openSecurity(row)">安全组</a-button><a-button v-if="row.status === 'online'" type="link" size="small" @click="drain(row)">排空</a-button><a-button type="link" danger size="small" @click="remove(row)">删除</a-button></a-space></td></tr><tr v-if="!loading && !rows.length"><td colspan="5" class="empty">暂无 Endpoint 节点</td></tr></tbody></table>
    <BusinessDrawer :open="open" :title="editing ? '编辑 Endpoint 节点' : '注册 Endpoint 节点'" :busy="loading" :dirty="true" @close="open = false"><a-alert type="info" show-icon message="不上传私钥" description="Endpoint 密钥和 root.pen 由部署材料提供，服务端只保存控制面地址。"/><a-form :model="draft" layout="vertical" @finish="save"><a-form-item label="节点名称" required><a-input v-model:value="draft.name" maxlength="120"/></a-form-item><a-form-item label="控制面地址" required><a-input v-model:value="draft.address" maxlength="255"/></a-form-item><a-form-item label="状态"><a-switch v-model:checked="draft.enabled"/></a-form-item></a-form><template #footer="{ requestClose }"><a-button @click="requestClose">取消</a-button><a-button type="primary" :loading="loading" @click="save">保存</a-button></template></BusinessDrawer>
    <BusinessDrawer v-if="securityOpen && securityTarget" :open="securityOpen" title="Endpoint 安全组" :description="securityTarget.name" :busy="securitySaving" :dirty="securityDirty" @close="securityOpen = false">
      <SecurityBindingEditor :key="securityTarget.id" resource="endpoint" :id="securityTarget.id" :can-bind="canManageSecurity" :can-configure="false" @saving="securitySaving = $event" @dirty="securityDirty = $event" />
    </BusinessDrawer>
  </section>
</template>
<style scoped>.endpoint-page{display:grid;gap:16px}.toolbar{display:flex;justify-content:space-between;gap:16px;align-items:flex-start}.toolbar h2{margin:0}.toolbar p{margin:4px 0;color:var(--console-muted)}table{width:100%;border-collapse:collapse}th,td{padding:11px;border-bottom:1px solid var(--console-border);text-align:start;white-space:nowrap}.empty{text-align:center;color:var(--console-muted);padding:32px}</style>
