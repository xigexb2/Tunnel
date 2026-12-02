<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef } from 'vue'
import { Checkbox } from 'ant-design-vue'
import { ApiError, api } from '../api'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { delegatedRoleOptions, platformRoleLabels, type DelegatedPlatformRole } from './platform-roles'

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
const role = ref<DelegatedPlatformRole>('operator')
const selectedGroup = ref('')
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
const dirty = computed(() => !sameGrants(current.value?.grants ?? []))
const atDefaults = computed(() => sameGrants(current.value?.default_grants ?? []))
const groups = computed(() => {
  const catalog = policy.value?.catalog ?? []
  const sections = new Map<string, PermissionSection>()
  const result = new Map<string, PermissionSection[]>()
  for (const item of catalog) {
    if (item.action) continue
    const section = { page: item, actions: [] }
    sections.set(item.key, section)
    if (!result.has(item.group)) result.set(item.group, [])
    result.get(item.group)?.push(section)
  }
  for (const item of catalog) {
    if (item.action && item.page) sections.get(item.page)?.actions.push(item)
  }
  return result
})
const activeGroup = computed(() => groups.value.has(selectedGroup.value) ? selectedGroup.value : groups.value.keys().next().value)
const sections = computed(() => activeGroup.value ? groups.value.get(activeGroup.value) ?? [] : [])
const { page, pageSize, total, visibleRows, setPage } = useListPage(
  () => sections.value.filter(section => matchesKeyword(
    keyword.value, section.page.label, ...section.actions.map(item => item.label))),
  () => [keyword.value, activeGroup.value, role.value],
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

function switchRole(next: DelegatedPlatformRole) {
  if (next === role.value || busy.value) return
  controlledChange(() => {
    role.value = next
    resetDraft(current.value?.grants ?? [])
    conflict.value = false
    error.value = ''
    notice.value = ''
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
      <a-button v-if="!policy || conflict" :loading="loading" @click="controlledChange(() => void load())">重新读取</a-button>
    </header>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-alert v-if="notice" :message="notice" type="success" show-icon />
    <a-spin v-if="loading && !policy" />
    <form v-if="policy && current" class="permissions-form" @submit.prevent="save">
      <div class="permissions-toolbar">
        <div class="permissions-role">
          <label for="role-permissions-select">编辑角色</label>
          <a-select
            id="role-permissions-select" :value="role" :options="delegatedRoleOptions"
            :disabled="busy" @change="switchRole"
          />
        </div>
        <div class="permissions-actions">
          <a-button html-type="button" :disabled="busy || conflict || atDefaults" @click="restoreDefaults">恢复默认选项</a-button>
          <a-button type="primary" html-type="submit" :loading="saving" :disabled="!dirty || loading || conflict">
            保存权限
          </a-button>
        </div>
      </div>

      <div v-if="groups.size > 1" class="permissions-groups" role="group" aria-label="功能分类">
        <a-button v-for="group in groups.keys()" :key="group" html-type="button"
          :type="activeGroup === group ? 'primary' : 'default'" :aria-pressed="activeGroup === group"
          @click="selectedGroup = group">
          {{ group }}
        </a-button>
      </div>

      <div class="tools">
        <a-input-search v-model:value="keyword" allow-clear aria-label="搜索权限" placeholder="搜索页面或操作权限" />
      </div>
      <div class="permissions-sections">
        <fieldset v-for="section in visibleRows" :key="section.page.key" class="permissions-section">
          <legend>{{ section.page.label }}</legend>
          <div class="permissions-view">
            <Checkbox
              :checked="draft.has(section.page.key)" :disabled="busy || conflict || !allowed(section.page)"
              @update:checked="checked => toggle(section.page, checked)">
              访问页面
            </Checkbox>
          </div>
          <div v-if="section.actions.length" class="permissions-items">
            <Checkbox v-for="item in section.actions" :key="item.key"
              :checked="draft.has(item.key)" :disabled="busy || conflict || !allowed(item)"
              @update:checked="checked => toggle(item, checked)">
              {{ item.label }}
            </Checkbox>
          </div>
        </fieldset>
      </div>
      <p v-if="!total" class="compact-empty">暂无匹配的权限</p>
      <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
    </form>

    <a-modal :open="Boolean(pendingChange)" title="放弃当前修改？" ok-text="放弃修改" cancel-text="继续编辑"
      :ok-button-props="{ danger: true }" @ok="confirmChange" @cancel="pendingChange = undefined">
      当前角色的权限修改尚未保存。
    </a-modal>
  </section>
</template>

<style scoped>
.role-permissions { display: grid; gap: 16px; }
.permissions-header, .permissions-toolbar, .permissions-role, .permissions-actions, .permissions-groups {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px 12px;
}
.permissions-header, .permissions-toolbar { justify-content: space-between; }
.permissions-header h2 { margin: 0 0 4px; font-size: 18px; }
.permissions-header p { margin: 0; color: var(--console-muted); }
.permissions-role :deep(.ant-select) { min-width: 132px; }
.permissions-toolbar, .permissions-groups { margin-block-end: 16px; }
.permissions-sections { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(290px, 100%), 1fr)); gap: 12px; }
.permissions-section {
  min-inline-size: 0;
  margin: 0;
  padding: 12px;
  background: var(--console-surface-muted);
  border: 1px solid var(--console-border);
  border-radius: 10px;
}
.permissions-section legend { float: none; width: auto; margin: 0; padding-inline: 4px; color: inherit; font-size: 14px; font-weight: 600; }
.permissions-items {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 12px;
  margin-block-start: 8px;
  padding-block-start: 8px;
  border-block-start: 1px solid var(--console-border);
}
.permissions-items :deep(.ant-checkbox-wrapper) { margin-inline-start: 0; }
@media (max-width: 560px) {
  .permissions-role, .permissions-actions { flex: 1 0 100%; }
  .permissions-role :deep(.ant-select) { flex: 1; }
  .permissions-actions > button { flex: 1; }
  .permissions-section :deep(.ant-checkbox-wrapper) { min-block-size: 36px; align-items: center; }
}
</style>
