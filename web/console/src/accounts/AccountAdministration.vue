<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { message, Switch, TabPane, Tabs } from 'ant-design-vue'
import { ApiError, type Account } from '../api'
import BusinessDrawer from '../layout/BusinessDrawer.vue'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { useConsole } from '../store'
import { credentialApi } from './credential-api'
import PasswordConfirmationDialog from './PasswordConfirmationDialog.vue'
import { delegatedRoleOptions, platformRoleLabels, type DelegatedPlatformRole } from './platform-roles'

const props = defineProps<{ accounts: Account[]; refreshing?: boolean }>()
const emit = defineEmits<{ changed: []; refresh: [] }>()
const state = useConsole()
const keyword = ref('')
const roleFilter = ref<string>()
const loginFilter = ref<string>()
const accountRoles = Object.entries(platformRoleLabels).map(([value, label]) => ({ value, label }))
const loginStatuses = ['已启用', '待首次改密', '已停用']
const loginStatus = (account: Account) => account.enabled === false ? '已停用' : account.must_change ? '待首次改密' : '已启用'
const roleLabel = (role: string) => Object.hasOwn(platformRoleLabels, role)
  ? platformRoleLabels[role as keyof typeof platformRoleLabels] : '未识别的角色'
const { page, pageSize, total, visibleRows, setPage } = useListPage(
  () => props.accounts.filter(account =>
    (!roleFilter.value || account.role === roleFilter.value)
    && (!loginFilter.value || loginStatus(account) === loginFilter.value)
    && matchesKeyword(keyword.value, account.username, account.role, roleLabel(account.role), loginStatus(account))),
  () => [keyword.value, roleFilter.value, loginFilter.value],
)
const editing = ref<Account>()
const form = reactive({ role: 'operator' as DelegatedPlatformRole, replacement: '' })
type Confirmation = { settings: true } | { settings: false; enabled: boolean }
const confirmation = ref<Confirmation>()
const busy = ref(false)
const error = ref('')
const confirmationError = ref('')
const conflict = ref(false)
const changed = computed(() => !!editing.value && (editing.value.role !== form.role || form.replacement.length > 0))
const canChange = computed(() => state.can('accounts.manage') && !!editing.value && !busy.value && !conflict.value)
const confirmText = computed(() => confirmation.value?.settings === false
  ? (confirmation.value.enabled ? '启用账号' : '停用账号')
  : '保存账号设置')

function open(account: Account) {
  if (!state.can('accounts.manage') || account.role === 'admin' || account.revision === undefined) return
  editing.value = { ...account }
  Object.assign(form, { role: account.role, replacement: '' })
  error.value = ''
  conflict.value = false
}

function close() {
  if (busy.value) return
  editing.value = undefined
  confirmation.value = undefined
  confirmationError.value = ''
  form.replacement = ''
  error.value = ''
}

function requestConfirmation(action: Confirmation) {
  if (!canChange.value || confirmation.value) return
  if (action.settings ? !changed.value : action.enabled === (editing.value?.enabled !== false)) return
  if (action.settings && form.replacement) {
    const bytes = new TextEncoder().encode(form.replacement).length
    if (bytes < 12 || bytes > 256) {
      error.value = '新临时密码须为 12 至 256 个 UTF-8 字节，并符合登录安全策略。'
      return
    }
  }
  error.value = ''
  confirmationError.value = ''
  confirmation.value = action
}

function dismissConfirmation() {
  if (busy.value) return
  confirmation.value = undefined
  confirmationError.value = ''
}

async function save(password: string) {
  const account = editing.value
  const action = confirmation.value
  if (!account || !action || !password || !canChange.value) return
  const change = action.settings ? {
    role: account.role === form.role ? undefined : form.role,
    reset_password: form.replacement || undefined,
  } : {
    enabled: action.enabled,
  }
  const patch = {
    expected_revision: account.revision,
    password,
    ...change,
  }
  confirmationError.value = ''
  busy.value = true
  try {
    const updated = await credentialApi<Account>('/accounts/' + encodeURIComponent(account.username), 'PATCH', patch)
    busy.value = false
    dismissConfirmation()
    if (action.settings) {
      message.success('账号设置已更新')
      close()
    } else {
      editing.value = updated
      message.success(updated.enabled ? '账号已启用' : '账号已停用')
    }
    emit('changed')
  } catch (reason) {
    if (reason instanceof ApiError && reason.status === 409) {
      busy.value = false
      dismissConfirmation()
      conflict.value = true
      error.value = '账号版本已变化。关闭后重新打开可读取最新设置。'
      emit('changed')
    } else confirmationError.value = reason instanceof Error ? reason.message : '账号设置更新失败'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="tools">
    <a-input-search v-model:value="keyword" allow-clear aria-label="搜索账号" placeholder="搜索账号、角色或状态" />
    <a-select v-model:value="roleFilter" :options="accountRoles" allow-clear aria-label="角色" placeholder="全部角色" />
    <a-select v-model:value="loginFilter" :options="loginStatuses.map(value => ({ value }))" allow-clear aria-label="登录状态" placeholder="全部状态" />
    <a-button :loading="refreshing" @click="emit('refresh')">刷新</a-button>
  </div>
  <business-table :data="visibleRows" :loading="refreshing" empty-text="暂无匹配的账号" :row-config="{ keyField: 'username' }" :first-row="(page - 1) * pageSize">
    <vxe-column field="username" title="账号" min-width="140" />
    <vxe-column title="角色" width="130"><template #default="{ row }">{{ roleLabel(row.role) }}</template></vxe-column>
    <vxe-column title="登录状态" width="150"><template #default="{ row }">
      <a-tag v-if="row.enabled === false" color="red">已停用</a-tag>
      <a-tag v-else :color="row.must_change ? 'orange' : 'green'">{{ row.must_change ? '待首次改密' : '已启用' }}</a-tag>
    </template></vxe-column>
    <vxe-column v-if="state.can('accounts.manage')" title="操作" width="105"><template #default="{ row }">
      <a-button v-if="row.role !== 'admin' && row.revision !== undefined" type="link" @click="open(row)">管理</a-button>
    </template></vxe-column>
  </business-table>
  <ListPagination :page="page" :page-size="pageSize" :total="total" :disabled="refreshing" @change="setPage" />
  <BusinessDrawer v-if="editing" :title="editing.username" description="账号管理" :busy="busy"
    :dirty="changed" @close="close">
    <template #summary>
      <a-descriptions :column="1" size="small">
        <a-descriptions-item label="当前角色">{{ roleLabel(editing.role) }}</a-descriptions-item>
        <a-descriptions-item label="登录状态">{{ loginStatus(editing) }}</a-descriptions-item>
      </a-descriptions>
    </template>
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-form :model="form" layout="vertical" @finish="requestConfirmation({ settings: true })">
      <Tabs>
        <TabPane key="access" tab="角色与接入">
          <a-form-item label="角色" html-for="account-editor-role" required>
            <a-select id="account-editor-role" v-model:value="form.role" :options="delegatedRoleOptions" :disabled="!canChange" />
          </a-form-item>
          <a-form-item label="允许登录" html-for="account-login-switch">
            <Switch id="account-login-switch" aria-label="允许登录" :checked="editing.enabled !== false"
              :disabled="!canChange" :loading="busy && confirmation?.settings === false"
              @change="value => requestConfirmation({ settings: false, enabled: value === true })" />
          </a-form-item>
        </TabPane>
        <TabPane key="password" tab="重置密码">
          <a-form-item label="新临时密码" html-for="account-editor-replacement" extra="留空保留当前密码。设置后，账号下次登录须修改临时密码。">
            <a-input-password id="account-editor-replacement" v-model:value="form.replacement" autocomplete="new-password" :disabled="!canChange" />
          </a-form-item>
        </TabPane>
      </Tabs>
      <button type="submit" hidden />
    </a-form>
    <template #footer="{ requestClose }">
      <a-space wrap>
        <a-button :disabled="busy" @click="requestClose">取消</a-button>
        <a-button type="primary" :loading="busy && confirmation?.settings === true" :disabled="!canChange || !changed"
          @click="requestConfirmation({ settings: true })">保存账号设置</a-button>
      </a-space>
    </template>
  </BusinessDrawer>
  <PasswordConfirmationDialog v-if="editing && confirmation" :title="`确认${confirmText}`" :confirm-text="confirmText"
    password-label="当前管理员密码" :busy="busy" :error="confirmationError"
    :danger="confirmation.settings === false && !confirmation.enabled" @confirm="save" @cancel="dismissConfirmation">
    <p v-if="confirmation.settings">保存「{{ editing.username }}」的设置后，该账号的现有登录会话将失效。</p>
    <p v-else-if="confirmation.enabled">启用后，「{{ editing.username }}」可以重新登录。</p>
    <p v-else>停用后，「{{ editing.username }}」将无法登录，现有登录会话将失效。</p>
  </PasswordConfirmationDialog>
</template>
