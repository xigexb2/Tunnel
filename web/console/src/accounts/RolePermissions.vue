<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef } from 'vue'
import { Checkbox, TabPane, Tabs } from 'ant-design-vue'
import { ApiError, api } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { platformRoleLabels, type DelegatedPlatformRole } from './platform-roles'

type Capability = { key: string; label: string; group: string; page?: string; action?: boolean }
type RoleGrant = {
  role: DelegatedPlatformRole
  grants: string[]
  default_grants: string[]
  max_grants: string[]
  revision: number
}
type RolePolicy = { roles: RoleGrant[]; catalog: Capability[] }
type PermissionSection = { page: Capability; actions: Capability[] }

const policy = shallowRef<RolePolicy>()
const role = ref<DelegatedPlatformRole>()
const roleKeyword = ref('')
const selectedGroup = ref<string>()
const keyword = ref('')
const draft = shallowRef<Set<string>>(new Set())
const loading = ref(false)
const saving = ref(false)
const conflict = ref(false)
const error = ref('')
const notice = ref('')
const pendingChange = shallowRef<(() => void)>()
const lifecycle = new AbortController()

const current = computed(() => policy.value?.roles.find(entry => entry.role === role.value))
const limits = computed(() => new Set(current.value?.max_grants))
const busy = computed(() => loading.value || saving.value)
const dirty = computed(() => Boolean(current.value && !sameGrants(current.value.grants)))
const atDefaults = computed(() => sameGrants(current.value?.default_grants ?? []))
const groups = computed(() => {
  const catalog = policy.value?.catalog ?? []
  const sections = new Map<string, PermissionSection>()
  for (const item of catalog) {
    if (item.action) continue
    sections.set(item.key, { page: item, actions: [] })
  }
  for (const item of catalog) {
    if (item.action && item.page) sections.get(item.page)?.actions.push(item)
  }
  return [...sections.values()]
})
const groupOptions = computed(() => [...new Set(groups.value.map(section => section.page.group))]
  .map(value => ({ value, label: value })))
const { page, pageSize, total, visibleRows, setPage } = useListPage(
  () => groups.value.filter(({ page, actions }) =>
    (!selectedGroup.value || page.group === selectedGroup.value)
    && matchesKeyword(keyword.value, page.key, page.label, page.group, ...actions.flatMap(item => [item.key, item.label]))),
  () => [keyword.value, selectedGroup.value, role.value],
)
const {
  page: rolePage, pageSize: rolePageSize, total: roleTotal, visibleRows: visibleRoles, setPage: setRolePage,
} = useListPage(
  () => (policy.value?.roles ?? []).filter(entry => matchesKeyword(roleKeyword.value, entry.role, platformRoleLabels[entry.role])),
  () => [roleKeyword.value],
)

function sameGrants(grants: string[]) {
  return draft.value.size === grants.length && grants.every(key => draft.value.has(key))
}

function resetDraft(grants: string[]) {
  draft.value = new Set(grants)
}

function controlledChange(change: () => void) {
  if (dirty.value) pendingChange.value = change
  else change()
}

function confirmChange() {
  const change = pendingChange.value
  pendingChange.value = undefined
  change?.()
}

function openRole(next: DelegatedPlatformRole) {
  if (busy.value) return
  role.value = next
  resetDraft(current.value?.grants ?? [])
  selectedGroup.value = undefined
  keyword.value = ''
  conflict.value = false
  error.value = ''
  notice.value = ''
}

function closeRole() {
  if (busy.value) return
  controlledChange(() => {
    role.value = undefined
    resetDraft([])
    conflict.value = false
    error.value = ''
  })
}

function allowed(item: Capability) {
  return limits.value.has(item.key) && (!item.page || draft.value.has(item.page))
}

function toggle(item: Capability, checked: boolean) {
  if (busy.value || conflict.value || !allowed(item)) return
  const grants = new Set(draft.value)
  if (checked) grants.add(item.key)
  else {
    grants.delete(item.key)
    // 移除页面访问时一并移除该页面的操作授权。
    for (const related of policy.value?.catalog ?? []) {
      if (related.page === item.key) grants.delete(related.key)
    }
  }
  draft.value = grants
  notice.value = ''
}

async function load() {
  if (busy.value) return
  loading.value = true
  error.value = ''
  notice.value = ''
  try {
    policy.value = await api<RolePolicy>('/role-permissions', 'GET', undefined, lifecycle.signal)
    resetDraft(current.value?.grants ?? [])
    conflict.value = false
  } catch (reason) {
    if (!lifecycle.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取角色权限失败'
  } finally {
    loading.value = false
  }
}

async function save() {
  const previous = current.value
  if (!previous || !policy.value || !dirty.value || busy.value || conflict.value) return
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    const updated = await api<RoleGrant>(`/role-permissions/${previous.role}`, 'PUT', {
      grants: Array.from(draft.value).sort(), revision: previous.revision,
    }, lifecycle.signal)
    policy.value = { ...policy.value, roles: policy.value.roles.map(entry => entry.role === updated.role ? updated : entry) }
    resetDraft(updated.grants)
    notice.value = `${platformRoleLabels[updated.role]}的权限已保存`
  } catch (reason) {
    if (lifecycle.signal.aborted) return
    conflict.value = reason instanceof ApiError && reason.status === 409
    error.value = conflict.value
      ? '角色权限已被其他管理员更新。请重新读取最新权限后再编辑。'
      : reason instanceof Error ? reason.message : '保存角色权限失败'
  } finally {
    saving.value = false
  }
}

function restoreDefaults() {
  if (current.value) resetDraft(current.value.default_grants)
  notice.value = ''
}

onMounted(load)
onUnmounted(() => lifecycle.abort())
</script>

<template>
  <section class="table-panel role-permissions" aria-labelledby="role-permissions-title">
    <header class="permissions-header">
      <div>
        <h2 id="role-permissions-title">角色权限</h2>
        <p>管理员拥有全部权限。其他角色可按功能设置页面访问和操作权限。</p>
      </div>
      <a-button :loading="loading" :disabled="saving" @click="controlledChange(() => void load())">刷新</a-button>
    </header>
    <a-alert v-if="error && !current" :message="error" type="error" show-icon />
    <a-alert v-if="notice && !current" :message="notice" type="success" show-icon />
    <div>
      <div class="tools"><a-input-search v-model:value="roleKeyword" allow-clear aria-label="搜索角色" placeholder="搜索角色名称" /></div>
      <business-table :data="visibleRoles" :loading="loading" :row-config="{ keyField: 'role' }" empty-text="暂无匹配的角色" :first-row="((rolePage) - 1) * (rolePageSize)">
        <vxe-column title="角色" min-width="140"><template #default="{ row }">{{ platformRoleLabels[row.role as DelegatedPlatformRole] }}</template></vxe-column>
        <vxe-column title="权限数" width="104"><template #default="{ row }">{{ row.grants.length }}</template></vxe-column>
        <vxe-column title="操作" width="104"><template #default="{ row }"><a-button type="link" @click="openRole(row.role)">管理</a-button></template></vxe-column>
      </business-table>
      <ListPagination :page="rolePage" :page-size="rolePageSize" :total="roleTotal" @change="setRolePage" />
    </div>
    <BusinessDrawer v-if="current" :title="platformRoleLabels[current.role]" description="角色权限" :width="880" :busy="busy"
      :dirty="false" @close="closeRole">
      <template #summary>
        <a-descriptions :column="1" size="small">
          <a-descriptions-item label="已授权项">{{ current.grants.length }}</a-descriptions-item>
          <a-descriptions-item label="权限范围上限">{{ current.max_grants.length }}</a-descriptions-item>
        </a-descriptions>
      </template>
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <a-alert v-if="notice" :message="notice" type="success" show-icon />
      <Tabs>
        <TabPane key="permissions" tab="菜单与操作">
          <div class="tools">
            <a-input-search v-model:value="keyword" allow-clear aria-label="搜索权限" placeholder="搜索页面或操作权限" />
            <a-select v-model:value="selectedGroup" :options="groupOptions" allow-clear aria-label="权限分类" placeholder="全部分类" />
            <a-button :loading="loading" :disabled="saving" @click="controlledChange(() => void load())">刷新</a-button>
          </div>
          <business-table :data="visibleRows" :loading="loading" empty-text="暂无匹配的权限" :first-row="((page) - 1) * (pageSize)">
            <vxe-column field="page.group" title="分类" min-width="118" class-name="wrap-table-cell" />
            <vxe-column field="page.label" title="页面" min-width="130" class-name="wrap-table-cell" />
            <vxe-column title="页面访问" width="105"><template #default="{ row }">
              <Checkbox :aria-label="`访问${row.page.label}`"
                :checked="draft.has(row.page.key)" :disabled="busy || conflict || !allowed(row.page)"
                @update:checked="checked => toggle(row.page, checked)" />
            </template></vxe-column>
            <vxe-column title="允许操作" min-width="260"><template #default="{ row }">
              <div v-if="row.actions.length" class="permissions-items">
                <Checkbox v-for="item in row.actions" :key="item.key"
                  :checked="draft.has(item.key)" :disabled="busy || conflict || !allowed(item)"
                  @update:checked="checked => toggle(item, checked)">
                  {{ item.label }}
                </Checkbox>
              </div>
              <span v-else>—</span>
            </template></vxe-column>
          </business-table>
          <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
        </TabPane>
      </Tabs>
      <template #footer>
        <a-space wrap>
          <a-button :disabled="busy" @click="closeRole">关闭</a-button>
          <a-button :disabled="busy || conflict || atDefaults" @click="restoreDefaults">恢复默认选项</a-button>
          <a-button type="primary" :loading="saving" :disabled="!dirty || loading || conflict" @click="save">保存权限</a-button>
        </a-space>
      </template>
    </BusinessDrawer>

    <a-modal :open="Boolean(pendingChange)" title="放弃当前修改？" ok-text="放弃修改" cancel-text="继续编辑" :mask-closable="false"
      :ok-button-props="{ danger: true }" @ok="confirmChange" @cancel="pendingChange = undefined">
      当前角色的权限修改尚未保存。
    </a-modal>
  </section>
</template>

<style scoped>
.role-permissions { display: grid; grid-template-columns: minmax(0, 1fr); gap: 16px; }
.permissions-header {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px 12px;
  justify-content: space-between;
}
.permissions-header h2 { margin: 0 0 4px; font-size: 18px; }
.permissions-header p { margin: 0; color: var(--console-muted); }
.permissions-items {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 12px;
  padding-block: 6px;
  white-space: normal;
}
.permissions-items :deep(.ant-checkbox-wrapper) { margin-inline-start: 0; }
@media (max-width: 560px) {
  .permissions-items :deep(.ant-checkbox-wrapper) { min-block-size: 36px; align-items: center; }
}
</style>
