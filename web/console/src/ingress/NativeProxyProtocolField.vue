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
  <a-form-item label="转发来源地址" html-for="mapping-forward-source-address">
    <template #extra>
      开启后通过 HAProxy PROXY v2 协议传递原始来源 IP 和端口。
      {{ kind === 'udp' ? '目标服务须能解析每个 UDP 数据报前的协议头。' : '目标服务须能解析 TCP 连接开头的协议头。' }}
      目标服务不支持时请关闭。
    </template>
    <Switch id="mapping-forward-source-address" v-model:checked="forwardSourceAddress" :disabled="disabled" />
    <a-alert v-if="reconnect" class="protocol-change" type="warning" show-icon message="保存后会断开此映射的现有连接。" />
  </a-form-item>
</template>

<style scoped>
.protocol-change { margin-block-start: 8px; }
</style>
