<script setup lang="ts">
import { computed } from 'vue'
import type { Mapping } from '../api'

type Version = NonNullable<Mapping['proxy_protocol']>

const version = defineModel<Mapping['proxy_protocol']>({ required: true })
const props = defineProps<{
  kind: Mapping['kind']
  original?: Pick<Mapping, 'enabled' | 'proxy_protocol'>
  disabled: boolean
}>()

const options = computed<{ label: string; value: 'off' | Version }[]>(() => [
  { label: '关闭', value: 'off' },
  ...(props.kind === 'tcp' ? [{ label: 'v1（文本）', value: 'v1' as const }] : []),
  { label: 'v2（二进制）', value: 'v2' },
])
const selected = computed({
  get: () => props.kind === 'udp' && version.value === 'v1' ? 'off' : version.value ?? 'off',
  set: (value: 'off' | Version) => { version.value = value === 'off' ? null : value },
})
const reconnect = computed(() => props.original?.enabled
  && (props.original.proxy_protocol ?? 'off') !== selected.value)
</script>

<template>
  <a-form-item label="PROXY protocol" html-for="mapping-proxy-protocol"
    :extra="kind === 'udp' ? '提供端为每个数据报写入 v2 头。原生端口需要监听具体 IP。' : '提供端在业务数据前写入含来源地址的协议头。'">
    <a-select id="mapping-proxy-protocol" v-model:value="selected" :options="options" :disabled="disabled" />
    <a-alert v-if="reconnect" class="protocol-change" type="warning" show-icon message="保存后会断开此映射的现有连接。" />
  </a-form-item>
</template>

<style scoped>
.protocol-change { margin-block-start: 8px; }
</style>
