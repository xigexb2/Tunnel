<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef } from 'vue'
import { Checkbox, Switch } from 'ant-design-vue'
import { ApiError, api, type Account } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { platformRoleLabels } from './platform-roles'

type Capability = { key: string; label: string; group: string; page?: string; action?: boolean }
type RoleGrant = {
  role: 'user'
  enabled: boolean
  default_enabled: boolean
  grants: string[]
  default_grants: string[]
  max_grants: string[]
  revision: number
}
type RolePolicy = { roles: RoleGrant[]; catalog: Capability[] }
type RoleAccountsPage = { rows: Account[]; total: number; page: number; page_size: number; has_more: boolean }
type RoleRow = { key: 'admin' | 'user'; label: string; enabled?: boolean; scope: string }
type PermissionSection = { page: Capability; actions: Capability[] }

const policy = shallowRef<RolePolicy>()
const editing = ref(false)
const selectedGroup = ref<string>()
const keyword = ref('')
const draft = shallowRef<Set<string>>(new Set())
const draftEnabled = ref(false)
const loading = ref(false)
const saving = ref(false)
const conflict = ref(false)
const error = ref('')
const notice = ref('')
const pendingChange = shallowRef<(() => void)>()
const memberRole = ref<'admin' | 'user'>()
const memberRows = shallowRef<Account[]>([])
const memberKeyword = ref('')
const memberEnabled = ref<boolean>()
const memberPage = ref(1)
const memberPageSize = ref(10)
const memberTotal = ref(0)
const membersOpen = ref(false)
const memberLoading = ref(false)
const assignOpen = ref(false)
const assignRole = ref<'admin' | 'user'>()
const assignOptions = shallowRef<Account[]>([])
const assignSelection = ref<string[]>([])
const assignLoading = ref(false)
const assignError = ref('')
const lifecycle = new AbortController()

const userRole = computed(() => policy.value?.roles.find(entry => entry.role === 'user'))
const current = computed(() => editing.value ? userRole.value : undefined)
// 管理员权限固定生效，服务端下发并允许修改的是用户角色。
const roles = computed<RoleRow[]>(() => [
  { key: 'admin', label: platformRoleLabels.admin, enabled: true, scope: '全部权限' },
  {
    key: 'user', label: platformRoleLabels.user, enabled: userRole.value?.enabled,
    scope: userRole.value ? `已配置 ${userRole.value.grants.length} 项` : '—',
  },
])
const limits = computed(() => new Set(current.value?.max_grants))
const busy = computed(() => loading.value || saving.value)
const dirty = computed(() => Boolean(current.value
  && (draftEnabled.value !== current.value.enabled || !sameGrants(current.value.grants))))
const atDefaults = computed(() => draftEnabled.value === current.value?.default_enabled
  && sameGrants(current.value?.default_grants ?? []))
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
  () => [keyword.value, selectedGroup.value, editing.value],
)

function sameGrants(grants: string[]) {
  return draft.value.size === grants.length && grants.every(key => draft.value.has(key))
}

/** 将角色启停与授权项一并同步到当前编辑草稿。 */
function resetDraft(grants: string[], enabled: boolean) {
  draft.value = new Set(grants)
  draftEnabled.value = enabled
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

/** 以用户角色最新的已加载策略开始编辑。 */
function openRole() {
  if (busy.value || !userRole.value) return
  editing.value = true
  resetDraft(userRole.value.grants, userRole.value.enabled)
  selectedGroup.value = undefined
  keyword.value = ''
  conflict.value = false
  error.value = ''
  notice.value = ''
}

function closeRole() {
  if (busy.value) return
  controlledChange(() => {
    editing.value = false
    resetDraft([], false)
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
    resetDraft(current.value?.grants ?? [], current.value?.enabled ?? false)
    conflict.value = false
  } catch (reason) {
    if (!lifecycle.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取角色权限失败'
  } finally {
    loading.value = false
  }
}

/** 打开角色关联账号抽屉，账号列表由服务端分页查询。 */
async function openMembers(role: 'admin' | 'user') {
  if (busy.value || memberLoading.value) return
  memberRole.value = role
  memberKeyword.value = ''
  memberEnabled.value = undefined
  memberPage.value = 1
  membersOpen.value = true
  await loadMembers()
}

async function loadMembers() {
  if (!memberRole.value) return
  memberLoading.value = true
  try {
    const query = new URLSearchParams({
      page: String(memberPage.value), page_size: String(memberPageSize.value),
    })
    if (memberKeyword.value.trim()) query.set('keyword', memberKeyword.value.trim())
    if (memberEnabled.value !== undefined) query.set('enabled', String(memberEnabled.value))
    const result = await api<RoleAccountsPage>(`/roles/${memberRole.value}/accounts?${query}`, 'GET', undefined, lifecycle.signal)
    memberRows.value = result.rows
    memberTotal.value = result.total
    memberPage.value = result.page
    memberPageSize.value = result.page_size
  } catch (reason) {
    if (!lifecycle.signal.aborted) error.value = reason instanceof Error ? reason.message : '读取角色账号失败'
  } finally {
    memberLoading.value = false
  }
}

function closeMembers() {
  if (memberLoading.value) return
  membersOpen.value = false
  memberRole.value = undefined
  memberEnabled.value = undefined
  memberRows.value = []
  memberTotal.value = 0
}

/** 读取未关联角色的账号，等待管理员明确选择后绑定。 */
async function openAssign() {
  if (!memberRole.value || memberLoading.value || assignLoading.value) return
  assignRole.value = memberRole.value
  assignSelection.value = []
  assignError.value = ''
  assignOpen.value = true
  assignLoading.value = true
  try {
    const accounts = await api<Account[]>('/accounts', 'GET', undefined, lifecycle.signal)
    assignOptions.value = accounts.filter(account => account.role === '')
  } catch (reason) {
    if (!lifecycle.signal.aborted) assignError.value = reason instanceof Error ? reason.message : '读取未关联账号失败'
  } finally {
    assignLoading.value = false
  }
}

function closeAssign() {
  if (assignLoading.value) return
  assignOpen.value = false
  assignRole.value = undefined
  assignOptions.value = []
  assignSelection.value = []
  assignError.value = ''
}

/** 顺序提交选中的账号，服务端按账号修订进行并发校验。 */
async function assignAccounts() {
  if (!assignRole.value || !assignSelection.value.length || assignLoading.value) return
  assignLoading.value = true
  assignError.value = ''
  try {
    for (const username of assignSelection.value) {
      const account = assignOptions.value.find(item => item.username === username)
      if (!account || account.revision === undefined) continue
      await api<Account>(`/roles/${assignRole.value}/accounts/${encodeURIComponent(username)}`, 'PUT', {
        expected_revision: String(account.revision),
      }, lifecycle.signal)
    }
    assignLoading.value = false
    closeAssign()
    notice.value = '用户已关联到角色'
    await loadMembers()
  } catch (reason) {
    if (!lifecycle.signal.aborted) assignError.value = reason instanceof Error ? reason.message : '关联用户失败'
  } finally {
    assignLoading.value = false
  }
}

function memberRoleLabel() {
  return memberRole.value === 'admin' ? platformRoleLabels.admin : platformRoleLabels.user
}

/** 使用已加载的版本保存角色开关和授权项，遇到并发更新时保留草稿。 */
async function save() {
  const previous = current.value
  if (!previous || !policy.value || !dirty.value || busy.value || conflict.value) return
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    const updated = await api<RoleGrant>('/role-permissions/user', 'PUT', {
      enabled: draftEnabled.value, grants: Array.from(draft.value).sort(), revision: previous.revision,
    }, lifecycle.signal)
    policy.value = { ...policy.value, roles: [updated] }
    resetDraft(updated.grants, updated.enabled)
    notice.value = '用户角色设置已保存'
  } catch (reason) {
    if (lifecycle.signal.aborted) return
    conflict.value = reason instanceof ApiError && reason.status === 409
    error.value = conflict.value
      ? '角色权限已更新。请刷新权限后重新编辑。'
      : reason instanceof Error ? reason.message : '保存角色权限失败'
  } finally {
    saving.value = false
  }
}

/** 将初始角色设置填入草稿，等待管理员确认保存。 */
function restoreDefaults() {
  if (current.value) resetDraft(current.value.default_grants, current.value.default_enabled)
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
        <p>用户角色的权限设置对所有用户账号生效。</p>
      </div>
      <a-button :loading="loading" :disabled="saving" @click="controlledChange(() => void load())">刷新</a-button>
    </header>
    <a-alert v-if="error && !current" :message="error" type="error" show-icon />
    <a-alert v-if="notice && !current" :message="notice" type="success" show-icon />
    <business-table :data="roles" :loading="loading" :row-config="{ keyField: 'key' }">
      <vxe-column field="label" title="角色" min-width="105" />
      <vxe-column title="状态" width="90"><template #default="{ row }">
        <a-tag v-if="row.enabled !== undefined" :color="row.enabled ? 'green' : 'red'">
          {{ row.enabled ? '已启用' : '已停用' }}
        </a-tag>
        <span v-else>—</span>
      </template></vxe-column>
      <vxe-column field="scope" title="权限" min-width="110" />
      <vxe-column title="操作" width="190"><template #default="{ row }">
        <a-space>
          <a-button type="link" :disabled="busy || memberLoading" @click="openMembers(row.key)">关联用户</a-button>
          <a-button v-if="row.key === 'user'" type="link" :disabled="!userRole || busy" @click="openRole">管理权限</a-button>
        </a-space>
      </template></vxe-column>
    </business-table>
    <BusinessDrawer v-if="current" title="用户权限" :width="880" :busy="busy"
      :dirty="false" @close="closeRole">
      <template #summary>
        <a-descriptions :column="1" size="small">
          <a-descriptions-item label="已配置权限">{{ current.grants.length }}</a-descriptions-item>
          <a-descriptions-item label="权限范围上限">{{ current.max_grants.length }}</a-descriptions-item>
        </a-descriptions>
      </template>
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <a-alert v-if="notice" :message="notice" type="success" show-icon />
      <a-form-item label="启用用户角色" html-for="user-role-enabled"
        extra="停用后，用户账号将无法登录，现有登录会话将失效。">
        <Switch id="user-role-enabled" v-model:checked="draftEnabled" aria-label="启用用户角色"
          :disabled="busy || conflict" @change="notice = ''" />
      </a-form-item>
      <div class="tools">
        <a-input-search v-model:value="keyword" allow-clear aria-label="搜索权限" placeholder="搜索页面或操作权限" />
        <a-select v-model:value="selectedGroup" :options="groupOptions" allow-clear aria-label="权限分类" placeholder="全部分类" />
        <a-button :loading="loading" :disabled="saving" @click="controlledChange(() => void load())">刷新</a-button>
      </div>
      <business-table :data="visibleRows" :loading="loading" empty-text="暂无匹配的权限" :first-row="(page - 1) * pageSize">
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
      <template #footer>
        <a-space wrap>
          <a-button :disabled="busy" @click="closeRole">关闭</a-button>
          <a-button :disabled="busy || conflict || atDefaults" @click="restoreDefaults">恢复默认选项</a-button>
          <a-button type="primary" :loading="saving" :disabled="!dirty || loading || conflict" @click="save">保存</a-button>
        </a-space>
      </template>
    </BusinessDrawer>

    <a-modal :open="Boolean(pendingChange)" title="放弃当前修改？" ok-text="放弃修改" cancel-text="继续编辑" :mask-closable="false"
      :ok-button-props="{ danger: true }" @ok="confirmChange" @cancel="pendingChange = undefined">
      用户角色的设置尚未保存。
    </a-modal>

    <BusinessDrawer v-if="membersOpen" :title="`${memberRoleLabel()}关联用户`" description="角色与账号绑定" :width="760"
      :busy="memberLoading" :dirty="false" @close="closeMembers">
      <template #summary>
        <a-descriptions :column="1" size="small">
          <a-descriptions-item label="角色">{{ memberRoleLabel() }}</a-descriptions-item>
          <a-descriptions-item label="账号数量">{{ memberTotal }}</a-descriptions-item>
        </a-descriptions>
      </template>
      <a-alert v-if="notice" :message="notice" type="success" show-icon />
      <a-alert v-if="error" :message="error" type="error" show-icon />
      <div class="tools">
        <a-input-search v-model:value="memberKeyword" allow-clear aria-label="搜索关联账号" placeholder="搜索账号" @search="memberPage = 1; void loadMembers()" />
        <a-select v-model:value="memberEnabled" allow-clear aria-label="账号状态" placeholder="全部状态"
          :options="[{ value: true, label: '已启用' }, { value: false, label: '已停用' }]" @change="memberPage = 1; void loadMembers()" />
        <a-button :loading="memberLoading" @click="void loadMembers()">刷新</a-button>
        <a-button type="primary" :disabled="memberLoading" @click="void openAssign()">添加用户</a-button>
      </div>
      <business-table :data="memberRows" :loading="memberLoading" empty-text="暂无关联账号" :row-config="{ keyField: 'username' }">
        <vxe-column field="username" title="账号" min-width="180" />
        <vxe-column title="账号状态" width="140"><template #default="{ row }">
          <a-tag v-if="row.enabled === false" color="red">已停用</a-tag>
          <a-tag v-else :color="row.must_change ? 'orange' : 'green'">{{ row.must_change ? '待首次改密' : '已启用' }}</a-tag>
        </template></vxe-column>
      </business-table>
      <ListPagination :page="memberPage" :page-size="memberPageSize" :total="memberTotal" :disabled="memberLoading"
        @change="value => { memberPage = value; void loadMembers() }" />
      <template #footer>
        <a-button :disabled="memberLoading" @click="closeMembers">关闭</a-button>
      </template>
    </BusinessDrawer>

    <a-modal v-model:open="assignOpen" title="添加用户" :confirm-loading="assignLoading"
      :ok-button-props="{ disabled: !assignSelection.length || assignLoading }" ok-text="关联" cancel-text="取消"
      @ok="void assignAccounts()" @cancel="closeAssign">
      <a-alert v-if="assignError" :message="assignError" type="error" show-icon />
      <a-spin :spinning="assignLoading && !assignOptions.length">
        <a-form layout="vertical">
          <a-form-item label="选择账号" extra="新建账号默认未关联角色，必须在这里手动关联。">
            <a-select v-model:value="assignSelection" mode="multiple" show-search option-filter-prop="label"
              :options="assignOptions.map(account => ({ value: account.username, label: account.username }))"
              :loading="assignLoading" :placeholder="assignOptions.length ? '请选择账号' : '暂无未关联角色的账号'"
              :disabled="assignLoading || !assignOptions.length" />
          </a-form-item>
        </a-form>
      </a-spin>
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
