<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import type { Client, RelayProtocol } from '../api'
import ClientKeyDialog from '../clients/ClientKeyDialog.vue'
import { mqttProfiles } from '../clients/mqtt/access'
import MqttClientEnrollment from '../clients/mqtt/relay/MqttClientEnrollment.vue'
import MqttRelayEditor from '../clients/mqtt/relay/MqttRelayEditor.vue'
import type { MqttRelay } from '../clients/mqtt/relay/api'
import { useConsole } from '../store'
import { relayLabels } from './mapping-fields'

const protocol = defineModel<RelayProtocol | null | undefined>({ required: true })
const props = defineProps<{
  providers: Array<Pick<Client, 'access' | 'online' | 'relay_protocols' | 'default_relay_protocol'> | undefined>
  disabled?: boolean
  id?: string
}>()
const emit = defineEmits<{ provider: [id: string] }>()

const fieldId = computed(() => props.id ?? 'mapping-relay-protocol')
const state = useConsole()
const creating = ref(false)
const enrolling = ref(false)
const connecting = ref(false)
const savedRelay = ref<Pick<MqttRelay, 'id' | 'label' | 'enabled'>>()
const savedClient = ref<Pick<Client, 'id' | 'label' | 'client_type'>>()
const profiles = ref<Awaited<ReturnType<typeof mqttProfiles>>>()
const canCreate = computed(() => state.can('mqttRelays.manage'))
const canEnroll = computed(() => state.can('clients.create'))
const canViewProfiles = computed(() => canEnroll.value
  || state.can('mappings.create') || state.can('mappings.edit') || state.can('public.manage'))
const selected = computed({
  get: () => protocol.value ?? 'inherit',
  set: (value: 'inherit' | RelayProtocol) => { protocol.value = value === 'inherit' ? undefined : value },
})
const allMqtt = computed(() => props.providers.length > 0
  && props.providers.every(provider => provider?.access?.type === 'mqtt'))
const profileIds = computed(() => [...new Set(props.providers.flatMap(provider =>
  provider?.access?.type === 'mqtt' ? [provider.access.profile_id] : []))])
const profileNames = computed(() => profileIds.value.map(id => profiles.value?.find(row => row.id === id)?.label ?? id))
const unavailableProfile = computed(() => profiles.value !== undefined
  && profileIds.value.some(id => !profiles.value?.some(profile => profile.id === id)))

watch([() => state.account?.username, canViewProfiles, () => profileIds.value.join(','), enrolling], async ([, allowed, linked, active], _, cleanup) => {
  profiles.value = undefined
  if (!allowed || !linked || active) return
  const request = new AbortController()
  cleanup(() => request.abort())
  try {
    const result = await mqttProfiles(request.signal)
    if (!request.signal.aborted) profiles.value = result
  } catch {
    // 目录无法读取时依然可以凭现有客户端接入配置显示工作中继。
  }
}, { immediate: true })

watch(() => state.account?.username, () => {
  creating.value = false
  enrolling.value = false
  connecting.value = false
  savedRelay.value = undefined
  savedClient.value = undefined
})

function created(relay: MqttRelay) {
  savedRelay.value = relay
  creating.value = false
  enrolling.value = canEnroll.value && relay.enabled
}

async function enrolled(client: Client) {
  enrolling.value = false
  savedRelay.value = undefined
  savedClient.value = client
  emit('provider', client.id)
  await nextTick()
  if (protocol.value && !supported(protocol.value)) protocol.value = undefined
}
const inherited = computed(() => {
  const defaults = props.providers.map(provider => {
    if (provider?.access?.type === 'mqtt') return 'mqtt'
    return provider?.online ? provider.default_relay_protocol : undefined
  })
  const reported = defaults[0]
  if (reported && defaults.every(item => item === reported)) return `继承提供端（${relayLabels[reported]}）`
  return props.providers.length > 1 ? '继承各提供端' : '继承提供端'
})
const knownProtocols = computed(() => props.providers.flatMap<RelayProtocol[]>(provider => {
  if (provider?.online && Array.isArray(provider.relay_protocols)) return [provider.relay_protocols]
  if (provider?.access?.type === 'mqtt') return [['mqtt']]
  return []
}))
const hasMqtt = computed(() => props.providers.some(provider => provider?.access?.type === 'mqtt'))
const supported = (value: RelayProtocol) => (value === 'mqtt' ? allMqtt.value && !unavailableProfile.value : !hasMqtt.value)
  && knownProtocols.value.every(protocols => protocols.includes(value))
const options = computed(() => [
  { label: inherited.value, value: 'inherit' },
  ...(Object.keys(relayLabels) as RelayProtocol[]).map(value => ({
    label: value === 'mqtt' && !allMqtt.value ? 'MQTT 桥接（需 MQTT 接入）' : relayLabels[value],
    value, disabled: !supported(value),
  })),
])
const help = computed(() => {
  if (!props.providers[0]) return '选择目标客户端后可查看它支持的中继。'
  if (protocol.value && !supported(protocol.value)) return '当前中继与目标客户端的接入方式或能力不匹配，请选择可用协议或继承。'
  const access = props.providers[0].access
  if (allMqtt.value) {
    if (unavailableProfile.value) return '目标客户端绑定的 MQTT 中继当前不可用，请检查中继状态。'
    if (!supported('mqtt')) return '在线目标客户端未报告 MQTT 工作中继。'
    if (access?.type === 'mqtt' && profileIds.value.length === 1) return `使用 MQTT 中继「${profileNames.value[0]}」。`
    return `按目标客户端绑定的 MQTT 中继转发：${profileNames.value.join('、')}。`
  }
  if (hasMqtt.value) return '所选目标客户端的接入方式不同，请继承各提供端的中继。'
  if (props.providers.every(provider => provider?.access?.type === 'direct')) {
    return '所选客户端使用直连接入。使用 MQTT 时，请选择已绑定中继的目标客户端。'
  }
  if (knownProtocols.value.length !== props.providers.length) return '部分提供端尚未报告当前工作中继能力。'
  return undefined
})
</script>

<template>
  <a-form-item label="工作中继" :html-for="fieldId" :extra="help">
    <div class="relay-input">
      <a-select :id="fieldId" v-model:value="selected" :options="options" :disabled="disabled || !providers[0]" />
      <a-button v-if="canCreate" html-type="button" :disabled="disabled" @click="creating = true">添加 MQTT 中继</a-button>
      <a-button v-if="canEnroll" html-type="button" :disabled="disabled" @click="enrolling = true">添加 MQTT 目标</a-button>
    </div>
    <a-alert v-if="savedClient" class="relay-created" type="success" show-icon closable
      :message="`已选用「${savedClient.label}」，部署并启动客户端后即可转发。`" @close="savedClient = undefined">
      <template v-if="state.can('clients.key')" #action>
        <a-button size="small" @click="connecting = true">连接客户端</a-button>
      </template>
    </a-alert>
    <a-alert v-else-if="savedRelay && !enrolling" class="relay-created" type="success" show-icon closable
      :message="`已添加 MQTT 中继「${savedRelay.label}」。`" @close="savedRelay = undefined" />
  </a-form-item>
  <MqttRelayEditor v-if="creating && canCreate" @close="creating = false" @saved="created" />
  <MqttClientEnrollment v-if="enrolling && canEnroll" :profile-id="savedRelay?.enabled ? savedRelay.id : undefined"
    @close="enrolling = false" @saved="enrolled" />
  <ClientKeyDialog v-if="connecting && savedClient && state.can('clients.key')" :client="savedClient" mqtt @close="connecting = false" />
</template>

<style scoped>
.relay-input { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.relay-input :deep(.ant-select) { flex: 1 1 200px; min-inline-size: 0; }
.relay-created { margin-block-start: 8px; }
</style>
