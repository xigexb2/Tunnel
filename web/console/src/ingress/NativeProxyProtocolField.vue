<script setup lang="ts">
import { computed } from 'vue'
import type { Mapping } from '../api'

type Version = NonNullable<Mapping['proxy_protocol']>

const version = defineModel<Mapping['proxy_protocol']>({ required: true })
const props = defineProps<{
  available: boolean
  original?: Pick<Mapping, 'enabled' | 'proxy_protocol'>
  disabled: boolean
}>()

const options: { label: string; value: 'off' | Version }[] = [
  { label: '关闭', value: 'off' },
  { label: 'v1（文本）', value: 'v1' },
  { label: 'v2（二进制）', value: 'v2' },
]
const selected = computed({
  get: () => version.value ?? 'off',
  set: (value: 'off' | Version) => { version.value = value === 'off' ? null : value },
})
const reconnect = computed(() => props.original?.enabled
  && (props.original.proxy_protocol ?? null) !== (version.value ?? null))
</script>

<template>
  <a-form-item v-if="available" label="PROXY protocol" html-for="mapping-proxy-protocol"
    extra="启用后，提供端会在业务数据前写入含来源地址的协议头。请确认提供端和目标服务支持所选版本。">
    <a-select id="mapping-proxy-protocol" v-model:value="selected" :options="options" :disabled="disabled" />
    <a-alert v-if="reconnect" class="protocol-change" type="warning" show-icon message="保存后会断开此映射的现有连接。" />
  </a-form-item>
  <a-alert v-else-if="original?.proxy_protocol" class="protocol-change" type="warning" show-icon
    message="保存为 UDP 映射会关闭 PROXY protocol。" />
</template>

<style scoped>
.protocol-change { margin-block-start: 8px; }
</style>
