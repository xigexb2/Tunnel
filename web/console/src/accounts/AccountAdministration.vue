<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { message, Radio } from 'ant-design-vue'
import { ApiError, type Account } from '../api'
import { useConsole } from '../store'
import { credentialApi } from './credential-api'
import { delegatedRoleOptions, platformRoleLabels, type DelegatedPlatformRole } from './platform-roles'

const props = defineProps<{ accounts: Account[] }>()
const emit = defineEmits<{ changed: [] }>()
const state = useConsole()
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
  <vxe-table :data="props.accounts" stripe :row-config="{ keyField: 'username' }">
    <vxe-column field="username" title="账号" min-width="140" />
    <vxe-column title="角色" width="130"><template #default="{ row }">{{ platformRoleLabels[row.role as keyof typeof platformRoleLabels] }}</template></vxe-column>
    <vxe-column title="登录状态" width="150"><template #default="{ row }">
      <a-tag v-if="row.enabled === false" color="red">已停用</a-tag>
      <a-tag v-else :color="row.must_change ? 'orange' : 'green'">{{ row.must_change ? '待首次改密' : '已启用' }}</a-tag>
    </template></vxe-column>
    <vxe-column v-if="state.can('accounts.manage')" title="操作" width="105"><template #default="{ row }">
      <a-button v-if="row.role !== 'admin' && row.revision !== undefined" type="link" @click="open(row)">管理</a-button>
    </template></vxe-column>
  </vxe-table>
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
