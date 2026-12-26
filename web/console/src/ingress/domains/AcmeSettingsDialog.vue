<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { message } from 'ant-design-vue'
import { api, ApiError } from '../../api'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import { useConsole } from '../../store'
import AcmeAuthorityFields from './AcmeAuthorityFields.vue'
import { authorityDraft, authorityInput, type AcmeAuthority, type AuthorityInput } from './acme-authority'

type Settings = { revision: number | null; authority: AcmeAuthority; eab_configured: boolean }
const emit = defineEmits<{ close: [] }>()
const state = useConsole()
const allowed = computed(() => state.account?.role === 'admin' && state.can('public.manage'))
const saved = shallowRef<Settings>()
const draft = ref(authorityDraft())
const loading = ref(false)
const saving = ref(false)
const error = ref('')
const conflict = ref(false)
let request: AbortController | undefined
const dirty = computed(() => {
  const item = saved.value
  if (!item) return false
  const value = draft.value
  return value.issuer !== item.authority.issuer || value.directory_url.trim() !== (item.authority.directory_url ?? '')
    || value.order_timeout_seconds !== item.authority.order_timeout_seconds
    || value.proxy_id !== (item.authority.proxy_id ?? null)
    || value.eab_mode !== authorityDraft(item.authority, item.eab_configured).eab_mode
    || Boolean(value.eab.kid || value.eab.hmac)
})

/** 仅在管理员拥有业务管理权限时读写，撤权即清理草稿并取消请求。 */
function reset() {
  request?.abort()
  request = undefined
  saved.value = undefined
  draft.value = authorityDraft()
  loading.value = false
  saving.value = false
  conflict.value = false
  error.value = ''
}

async function load() {
  if (!allowed.value || loading.value || saving.value) return
  reset()
  const controller = new AbortController()
  request = controller
  loading.value = true
  try {
    const settings = await api<Settings>('/acme-settings', 'GET', undefined, controller.signal)
    if (controller.signal.aborted) return
    draft.value = authorityDraft(settings.authority, settings.eab_configured)
    saved.value = settings
  } catch {
    if (!controller.signal.aborted) error.value = '全局签发设置加载失败，请重试。'
  } finally {
    if (request === controller) loading.value = false
  }
}

async function save() {
  const current = saved.value
  if (!allowed.value || !current || !dirty.value || conflict.value || saving.value || loading.value) return
  let input: AuthorityInput
  try {
    input = authorityInput(draft.value)
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : '请检查签发机构设置'
    return
  }
  const controller = new AbortController()
  request = controller
  saving.value = true
  error.value = ''
  try {
    await api<Settings>('/acme-settings', 'PUT', { ...input, revision: current.revision }, controller.signal)
    if (controller.signal.aborted) return
    reset()
    message.success('已保存全局签发设置')
    emit('close')
  } catch (reason) {
    if (controller.signal.aborted) return
    conflict.value = reason instanceof ApiError && reason.status === 409
    error.value = conflict.value ? '设置已由其他管理员修改。重新加载会丢弃本次编辑。'
      : reason instanceof ApiError ? reason.message : '保存失败，请检查签发设置并重试。'
  } finally {
    if (request === controller) saving.value = false
  }
}

watch([allowed, () => state.account?.username], ([active]) => {
  reset()
  if (active) void load()
}, { immediate: true })
onBeforeUnmount(reset)
</script>

<template>
  <BusinessDrawer title="全局签发设置" description="ACME 自动签发与续签" :width="600" :busy="saving"
    :dirty="dirty" @close="emit('close')">
    <a-alert v-if="!allowed" type="warning" message="仅具有业务管理权限的管理员可设置全局签发机构。" show-icon />
    <a-spin v-else-if="loading" tip="正在读取签发设置" />
    <template v-else>
      <a-alert v-if="error" type="error" :message="error" show-icon class="settings-notice">
        <template v-if="!saved || conflict" #action>
          <a-button size="small" @click="load">{{ conflict ? '放弃编辑并重新加载' : '重试' }}</a-button>
        </template>
      </a-alert>
      <a-form v-if="saved" layout="vertical" :model="draft" @finish="save">
        <a-alert class="settings-notice" type="info" show-icon message="仅影响继承全局设置的域名"
          description="新设置在下次签发或续签时生效。已有证书继续使用，单独指定签发机构的域名不受影响。" />
        <AcmeAuthorityFields v-model="draft" :disabled="saving || conflict" />
      </a-form>
    </template>
    <template #footer="{ requestClose }">
      <a-button :disabled="saving" @click="requestClose">{{ dirty ? '取消' : '关闭' }}</a-button>
      <a-button v-if="allowed && saved" type="primary" :disabled="!dirty || conflict" :loading="saving" @click="save">保存</a-button>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.settings-notice { margin-block-end: 18px; }
</style>
