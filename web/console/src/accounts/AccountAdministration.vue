<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { message, Radio } from 'ant-design-vue'
import { ApiError, type Account } from '../api'
import { useCompactContent } from '../layout/useCompactContent'
import ListPagination from '../lists/ListPagination.vue'
import { matchesKeyword, useListPage } from '../lists/useListPage'
import { useConsole } from '../store'
import { credentialApi } from './credential-api'
import { delegatedRoleOptions, platformRoleLabels, type DelegatedPlatformRole } from './platform-roles'

const props = defineProps<{ accounts: Account[] }>()
const emit = defineEmits<{ changed: [] }>()
const state = useConsole()
const compact = useCompactContent()
const keyword = ref('')
const roleFilter = ref<string>()
const loginFilter = ref<string>()
const accountRoles = Object.entries(platformRoleLabels).map(([value, label]) => ({ value, label }))
const loginStatuses = ['已启用', '待首次改密', '已停用']
const loginStatus = (account: Account) => account.enabled === false ? '已停用' : account.must_change ? '待首次改密' : '已启用'
const roleLabel = (role: string) => platformRoleLabels[role as keyof typeof platformRoleLabels] ?? role
const { page, pageSize, total, visibleRows, setPage } = useListPage(
  () => props.accounts.filter(account =>
    (!roleFilter.value || account.role === roleFilter.value)
    && (!loginFilter.value || loginStatus(account) === loginFilter.value)
    && matchesKeyword(keyword.value, account.username, roleLabel(account.role), loginStatus(account))),
  () => [keyword.value, roleFilter.value, loginFilter.value],
)
const editing = ref<Account>()
const form = reactive({ login: 'allowed' as 'allowed' | 'disabled', role: 'operator' as DelegatedPlatformRole, password: '', replacement: '' })
const busy = ref(false)
const error = ref('')
const conflict = ref(false)
const enabled = computed(() => form.login === 'allowed')
const changed = computed(() => editing.value && (editing.value.role !== form.role
  || (editing.value.enabled !== false) !== enabled.value || form.replacement.length > 0))

function open(account: Account) {
  if (!state.can('accounts.manage') || account.role === 'admin' || account.revision === undefined) return
  editing.value = { ...account }
  Object.assign(form, { role: account.role, login: account.enabled === false ? 'disabled' : 'allowed', password: '', replacement: '' })
  error.value = ''
  conflict.value = false
}

function close() {
  if (busy.value) return
  editing.value = undefined
  form.password = ''
  form.replacement = ''
  error.value = ''
}

async function save() {
  const account = editing.value
  if (!state.can('accounts.manage') || !account || !changed.value || busy.value || conflict.value) return
  if (!form.password) {
    error.value = '请填写当前管理员密码确认操作。'
    return
  }
  const patch = {
    expected_revision: account.revision,
    password: form.password,
    role: account.role === form.role ? undefined : form.role,
    enabled: (account.enabled !== false) === enabled.value ? undefined : enabled.value,
    reset_password: form.replacement || undefined,
  }
  error.value = ''
  busy.value = true
  try {
    await credentialApi('/accounts/' + encodeURIComponent(account.username), 'PATCH', patch)
    message.success('账号设置已更新')
    busy.value = false
    close()
    emit('changed')
  } catch (reason) {
    form.password = ''
    if (reason instanceof ApiError && reason.status === 409) {
      conflict.value = true
      error.value = '账号版本已变化。关闭后重新打开可读取最新设置。'
      emit('changed')
    } else error.value = reason instanceof Error ? reason.message : '账号设置更新失败'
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
  </div>
  <template v-if="compact">
    <ul v-if="visibleRows.length" class="compact-list">
      <li v-for="row in visibleRows" :key="row.username" class="compact-card">
        <div class="compact-card__header">
          <h3 class="compact-card__title">{{ row.username }}</h3>
          <a-tag :color="row.enabled === false ? 'red' : row.must_change ? 'orange' : 'green'">{{ loginStatus(row) }}</a-tag>
        </div>
        <p class="compact-card__description">{{ roleLabel(row.role) }}</p>
        <div v-if="state.can('accounts.manage') && row.role !== 'admin' && row.revision !== undefined" class="compact-card__actions">
          <a-button type="link" @click="open(row)">管理</a-button>
        </div>
      </li>
    </ul>
    <p v-else class="compact-empty">暂无匹配的账号</p>
  </template>
  <vxe-table v-else :data="visibleRows" empty-text="暂无匹配的账号" :row-config="{ keyField: 'username' }">
    <vxe-column field="username" title="账号" min-width="140" />
    <vxe-column title="角色" width="130"><template #default="{ row }">{{ roleLabel(row.role) }}</template></vxe-column>
    <vxe-column title="登录状态" width="150"><template #default="{ row }">
      <a-tag v-if="row.enabled === false" color="red">已停用</a-tag>
      <a-tag v-else :color="row.must_change ? 'orange' : 'green'">{{ row.must_change ? '待首次改密' : '已启用' }}</a-tag>
    </template></vxe-column>
    <vxe-column v-if="state.can('accounts.manage')" title="操作" width="105"><template #default="{ row }">
      <a-button v-if="row.role !== 'admin' && row.revision !== undefined" type="link" @click="open(row)">管理</a-button>
    </template></vxe-column>
  </vxe-table>
  <ListPagination :page="page" :page-size="pageSize" :total="total" @change="setPage" />
  <a-modal :open="Boolean(editing)" :title="`管理账号 · ${editing?.username ?? ''}`" :confirm-loading="busy"
    :closable="!busy" :mask-closable="false" :keyboard="!busy" :ok-button-props="{ disabled: !changed || conflict }"
    ok-text="保存账号设置" @ok="save" @cancel="close">
    <a-alert v-if="error" :message="error" type="error" show-icon />
    <a-form layout="vertical" @finish="save">
      <a-form-item label="角色" html-for="account-editor-role">
        <a-select id="account-editor-role" v-model:value="form.role" :options="delegatedRoleOptions" :disabled="busy" />
      </a-form-item>
      <a-form-item label="登录状态" html-for="account-login-allowed">
        <Radio.Group v-model:value="form.login" name="account-editor-login" :disabled="busy">
          <Radio id="account-login-allowed" value="allowed">允许登录</Radio>
          <Radio id="account-login-disabled" value="disabled">停用账号</Radio>
        </Radio.Group>
      </a-form-item>
      <a-form-item label="新临时密码" html-for="account-editor-replacement" extra="需要重置密码时填写。账号下次登录须修改临时密码。">
        <a-input-password id="account-editor-replacement" v-model:value="form.replacement" autocomplete="new-password" :disabled="busy" />
      </a-form-item>
      <a-form-item label="当前管理员密码" html-for="account-editor-password" required extra="保存后，此账号现有登录会话将失效。">
        <a-input-password id="account-editor-password" v-model:value="form.password" autocomplete="current-password" :disabled="busy" />
      </a-form-item>
    </a-form>
  </a-modal>
</template>
