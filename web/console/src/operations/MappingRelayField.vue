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
  if (provider?.access?.type === 'mqtt') return [['mqtt']]
  return provider?.online && provider.relay_protocols !== undefined ? [provider.relay_protocols] : []
}))
const supported = (value: RelayProtocol) => value !== 'mqtt'
  && knownProtocols.value.every(protocols => protocols.includes(value))
const options = computed(() => [
  { label: inherited.value, value: 'inherit' },
  ...(Object.keys(relayLabels) as RelayProtocol[]).filter(value => value !== 'mqtt').map(value => ({
    label: relayLabels[value], value, disabled: !supported(value),
  })),
])
const help = computed(() => {
  if (!props.providers[0]) return '选择提供端后可查看它报告的中继能力。'
  if (protocol.value && !supported(protocol.value)) return '部分提供端未启用当前选择的中继，请选择可用协议或继承。'
  if (knownProtocols.value.length !== props.providers.length) return '部分提供端尚未报告当前工作中继能力。'
  return undefined
})
</script>

<template>
  <a-form-item label="工作中继" :html-for="fieldId" :extra="help">
    <a-select :id="fieldId" v-model:value="selected" :options="options" :disabled="disabled || !providers[0]" />
  </a-form-item>
</template>
