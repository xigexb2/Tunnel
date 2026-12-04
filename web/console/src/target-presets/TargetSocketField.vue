<script setup lang="ts">
import { ref, watch } from 'vue'
import MappingTargetAddress from '../operations/mapping-editor/MappingTargetAddress.vue'
import { splitTarget, targetAuthority, type TargetAddress } from '../operations/mapping-editor/mapping-target'

defineProps<{ idPrefix: string; disabled?: boolean }>()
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
</script>

<template>
  <MappingTargetAddress :id-prefix="idPrefix" :disabled="disabled" :host="address.host" :port="address.port"
    @update:host="update({ ...address, host: $event })" @update:port="update({ ...address, port: $event })" />
</template>
