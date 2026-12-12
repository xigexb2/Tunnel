<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, useId } from 'vue'
import { api, type Client } from '../../../api'
import BusinessDrawer from '../../../layout/BusinessDrawer.vue'
import { useConsole } from '../../../store'
import ClientAccessFields from '../AccessFields.vue'
import { createClient, defaultAccess, type AccessDraft } from '../access'

const props = defineProps<{ profileId?: string }>()
const emit = defineEmits<{ close: []; saved: [client: Client] }>()
const state = useConsole()
const draft = reactive<{ label: string; access: AccessDraft }>({
  label: '', access: { ...defaultAccess(), type: 'mqtt', profileId: props.profileId },
})
function draftKey() {
  const { type, profileId, authentication, credentialRef } = draft.access
  return JSON.stringify([draft.label.trim(), type, ...(type === 'mqtt'
    ? [profileId, authentication, ...(authentication === 'independent' ? [credentialRef.trim()] : [])] : [])])
}
const initial = draftKey()
const busy = ref(false)
const error = ref('')
const registered = ref<{ id: string; label: string }>()
const formId = 'mqtt-client-form-' + useId()
const labelId = formId + '-label'
const dirty = computed(() => !registered.value && initial !== draftKey())
const request = new AbortController()
onBeforeUnmount(() => request.abort())

async function save() {
  if (busy.value || !state.can('clients.create')) return
  busy.value = true
  error.value = ''
  try {
    registered.value ??= await createClient({ ...draft, client_type: 'native' }, request.signal)
    const clients = await api<Client[]>('/clients/options', 'GET', undefined, request.signal)
    if (request.signal.aborted) return
    const client = clients.find(item => item.id === registered.value?.id)
    if (!client) throw new Error('客户端列表暂未同步')
    if (!state.devices.some(item => item.id === client.id)) state.devices.push(client)
    emit('saved', client)
  } catch (reason) {
    if (request.signal.aborted) return
    error.value = registered.value
      ? `已添加「${registered.value.label}」，暂时无法在穿透中选用。请重新读取客户端。`
      : reason instanceof Error ? reason.message : '添加客户端失败，请稍后重试'
  } finally {
    if (!request.signal.aborted) busy.value = false
  }
}
</script>

<template>
  <BusinessDrawer title="添加 MQTT 目标客户端" :width="620" :busy="busy" :dirty="dirty" @close="emit('close')">
    <a-form :id="formId" :model="draft" layout="vertical" @finish="save">
      <a-alert v-if="error" type="error" show-icon :message="error" />
      <a-form-item label="客户端名称" :html-for="labelId" required>
        <a-input :id="labelId" v-model:value="draft.label" :maxlength="60" :disabled="busy || Boolean(registered)" />
      </a-form-item>
      <ClientAccessFields v-model="draft.access" :disabled="busy || Boolean(registered)" mqtt-only />
    </a-form>
    <template #footer="{ requestClose }">
      <a-button :disabled="busy" @click="requestClose">关闭</a-button>
      <a-button type="primary" html-type="submit" :form="formId" :loading="busy">
        {{ registered ? '重新读取客户端' : '添加并选用' }}
      </a-button>
    </template>
  </BusinessDrawer>
</template>
