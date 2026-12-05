<script setup lang="ts">
import { computed } from 'vue'
import type { Client } from '../api'

type Selection = 'inherit' | 'enabled' | 'disabled'

const compression = defineModel<boolean | null | undefined>({ required: true })
const props = defineProps<{
  providers: Array<Pick<Client, 'online' | 'default_relay_compression'> | undefined>
  disabled?: boolean
  id?: string
}>()

const fieldId = computed(() => props.id ?? 'mapping-relay-compression')
const selected = computed({
  get: (): Selection => compression.value == null ? 'inherit' : compression.value ? 'enabled' : 'disabled',
  set: (value: Selection) => { compression.value = value === 'inherit' ? undefined : value === 'enabled' },
})
const lacksCompressionPolicy = computed(() => props.providers.some(provider =>
  provider?.online && provider.default_relay_compression == null,
))
const inherited = computed(() => {
  const defaults = props.providers.map(provider => provider?.online ? provider.default_relay_compression : undefined)
  if (defaults[0] != null && defaults.every(value => value === defaults[0])) {
    return defaults[0] ? '继承提供端（开启）' : '继承提供端（关闭）'
  }
  return props.providers.length > 1 ? '继承各提供端' : '继承提供端'
})
const options = computed(() => [
  { label: inherited.value, value: 'inherit' },
  { label: '开启', value: 'enabled', disabled: lacksCompressionPolicy.value },
  { label: '关闭', value: 'disabled', disabled: lacksCompressionPolicy.value },
])
</script>

<template>
  <a-form-item label="中继压缩" :html-for="fieldId"
    :extra="lacksCompressionPolicy ? '指定压缩策略需要所有在线提供端上报默认压缩设置。' : undefined">
    <a-select :id="fieldId" v-model:value="selected" :options="options" :disabled="disabled || !providers[0]" />
  </a-form-item>
</template>
