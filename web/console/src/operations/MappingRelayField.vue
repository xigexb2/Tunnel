<script setup lang="ts">
import { computed } from 'vue'
import type { Client, RelayProtocol } from '../api'
import { relayLabels } from './mapping-fields'

const protocol = defineModel<RelayProtocol | null | undefined>({ required: true })
const props = defineProps<{
  providers: Array<Pick<Client, 'access' | 'online' | 'relay_protocols' | 'default_relay_protocol'> | undefined>
  disabled?: boolean
  id?: string
}>()

const fieldId = computed(() => props.id ?? 'mapping-relay-protocol')
const selected = computed({
  get: () => protocol.value ?? 'inherit',
  set: (value: 'inherit' | RelayProtocol) => { protocol.value = value === 'inherit' ? undefined : value },
})
const allMqtt = computed(() => props.providers.length > 0
  && props.providers.every(provider => provider?.access?.type === 'mqtt'))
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
const supported = (value: RelayProtocol) => (value === 'mqtt' ? allMqtt.value : !hasMqtt.value)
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
    if (!supported('mqtt')) return '在线目标客户端未报告 MQTT 工作中继。'
    return props.providers.length === 1 && access?.type === 'mqtt'
      ? `使用目标客户端的 MQTT 接入配置 ${access.profile_id}。`
      : '使用各目标客户端的 MQTT 接入配置。'
  }
  if (hasMqtt.value) return '所选目标客户端的接入方式不同，请继承各提供端的中继。'
  if (props.providers.every(provider => provider?.access?.type === 'direct')) {
    return '使用 MQTT 中继时，请选择以 MQTT 桥接方式添加的目标客户端。'
  }
  if (knownProtocols.value.length !== props.providers.length) return '部分提供端尚未报告当前工作中继能力。'
  return undefined
})
</script>

<template>
  <a-form-item label="工作中继" :html-for="fieldId" :extra="help">
    <a-select :id="fieldId" v-model:value="selected" :options="options" :disabled="disabled || !providers[0]" />
  </a-form-item>
</template>
