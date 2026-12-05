<script setup lang="ts">
import { ref, watch } from 'vue'
import MappingTargetAddress from '../operations/mapping-editor/MappingTargetAddress.vue'
import { splitTarget, targetAuthority, targetHost, type TargetAddress } from '../operations/mapping-editor/mapping-target'

const props = defineProps<{ idPrefix: string; disabled?: boolean; ipOnly?: boolean }>()
const target = defineModel<string>({ required: true })
const address = ref(splitTarget(target.value))
let emitted = target.value

watch(target, value => {
  if (value !== emitted) {
    emitted = value
    address.value = splitTarget(value)
  }
})

function update(next: TargetAddress) {
  address.value = next
  try {
    emitted = targetAuthority(next)
  } catch {
    emitted = ''
  }
  target.value = emitted
}

function validate() {
  if (!address.value.host.trim()) throw new Error(props.ipOnly ? '请输入目的 IP 地址' : '请输入目的地址')
  targetHost(address.value.host, true, props.ipOnly)
  if (address.value.port == null) throw new Error('请输入目的端口')
  return targetAuthority(address.value)
}

function hasIncompleteTarget() {
  return !target.value && (Boolean(address.value.host.trim()) || address.value.port != null)
}

defineExpose({ validate, hasIncompleteTarget })
</script>

<template>
  <MappingTargetAddress :id-prefix="idPrefix" :disabled="disabled" :ip-only="ipOnly" :host="address.host" :port="address.port"
    @update:host="update({ ...address, host: $event })" @update:port="update({ ...address, port: $event })" />
</template>
