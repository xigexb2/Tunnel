<script setup lang="ts">
import { computed } from 'vue'
import { Switch } from 'ant-design-vue'
import type { Mapping } from '../api'

const version = defineModel<Mapping['proxy_protocol']>({ required: true })
const props = defineProps<{
  kind: Mapping['kind']
  original?: Pick<Mapping, 'enabled' | 'proxy_protocol'>
  disabled: boolean
}>()

const forwardSourceAddress = computed({
  get: () => version.value === 'v2',
  set: enabled => { version.value = enabled ? 'v2' : null },
})
const reconnect = computed(() => props.original?.enabled
  && (props.original.proxy_protocol === 'v2') !== forwardSourceAddress.value)
</script>

<template>
  <a-form-item label="转发来源地址" html-for="mapping-forward-source-address"
    :extra="kind === 'udp' ? '目标服务须能解析数据报中的 PROXY 协议头。原生端口需要监听具体 IP。' : '目标服务须能解析 PROXY 协议头。'">
    <Switch id="mapping-forward-source-address" v-model:checked="forwardSourceAddress" :disabled="disabled" />
    <a-alert v-if="reconnect" class="protocol-change" type="warning" show-icon message="保存后会断开此映射的现有连接。" />
  </a-form-item>
</template>

<style scoped>
.protocol-change { margin-block-start: 8px; }
</style>
