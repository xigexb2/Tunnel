<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ApiError } from '../../api'
import { defaultAccess, mqttProfiles, type AccessDraft } from './access'

const draft = defineModel<AccessDraft>({ required: true })
defineProps<{ disabled: boolean }>()

const accessOptions = [
  { label: '直连服务器', value: 'direct' },
  { label: 'MQTT 桥接', value: 'mqtt' },
]
const profiles = ref<Awaited<ReturnType<typeof mqttProfiles>>>([])
const loading = ref(false)
const error = ref('')
const attempt = ref(0)
const selected = computed(() => profiles.value.find(profile => profile.id === draft.value.profileId))
const authenticationOptions = computed(() => [
  { label: '独立认证', value: 'independent' },
  { label: '共用认证', value: 'shared', disabled: !selected.value?.allow_shared },
])

function changeMode(type: AccessDraft['type']) {
  draft.value = { ...defaultAccess(), type }
}

function changeProfile(profileId: AccessDraft['profileId']) {
  const profile = profiles.value.find(item => item.id === profileId)
  const authentication = profile?.allow_shared ? draft.value.authentication : 'independent'
  draft.value = { ...draft.value, profileId, authentication, credentialRef: '' }
}

function update(values: Partial<AccessDraft>) {
  draft.value = { ...draft.value, ...values }
}

watch([() => draft.value.type, attempt], async ([type], _, onCleanup) => {
  profiles.value = []
  loading.value = type === 'mqtt'
  error.value = ''
  if (type !== 'mqtt') return

  const request = new AbortController()
  onCleanup(() => request.abort())
  try {
    profiles.value = await mqttProfiles(request.signal)
    if (draft.value.profileId && !selected.value) changeProfile(undefined)
    else if (draft.value.authentication === 'shared' && !selected.value?.allow_shared) {
      update({ authentication: 'independent' })
    }
  } catch (reason) {
    if (!request.signal.aborted) error.value = reason instanceof ApiError ? reason.message : '无法读取 MQTT 接入配置'
  } finally {
    if (!request.signal.aborted) loading.value = false
  }
}, { immediate: true })
</script>

<template>
  <a-form-item label="接入方式" html-for="client-access-type" required>
    <a-select id="client-access-type" :value="draft.type" :options="accessOptions" :disabled="disabled"
      @update:value="changeMode" />
  </a-form-item>
  <template v-if="draft.type === 'mqtt'">
    <a-form-item label="MQTT 接入配置" html-for="client-mqtt-profile" required
      :extra="!loading && !error && profiles.length === 0 ? '服务端还未配置可用的 MQTT Broker。' : undefined">
      <a-select id="client-mqtt-profile" :value="draft.profileId" :loading="loading" :disabled="disabled || loading"
        :options="profiles.map(profile => ({ value: profile.id, label: profile.label }))"
        placeholder="选择 MQTT 接入配置" show-search option-filter-prop="label" @update:value="changeProfile" />
      <div v-if="error" role="alert">
        {{ error }}
        <a-button type="link" size="small" :disabled="disabled" @click="attempt++">重试</a-button>
      </div>
    </a-form-item>
    <a-form-item v-if="selected" label="Broker 认证" html-for="client-mqtt-authentication" required>
      <a-select id="client-mqtt-authentication" :value="draft.authentication" :options="authenticationOptions"
        :disabled="disabled" @update:value="(authentication: AccessDraft['authentication']) => update({ authentication })" />
    </a-form-item>
    <a-form-item v-if="selected && draft.authentication === 'independent'"
      label="客户端凭据引用" html-for="client-mqtt-credential" extra="填写服务端 MQTT 配置中的客户端凭据标识。" required>
      <a-input id="client-mqtt-credential" :value="draft.credentialRef" :disabled="disabled"
        :maxlength="80" autocomplete="off" @update:value="(credentialRef: string) => update({ credentialRef })" />
    </a-form-item>
  </template>
</template>
