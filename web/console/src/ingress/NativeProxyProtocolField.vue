<script setup lang="ts">
import { computed } from 'vue'
import { Select } from 'ant-design-vue'
import type { Mapping } from '../api'

const version = defineModel<Mapping['proxy_protocol']>({ required: true })
const props = defineProps<{
  kind: Mapping['kind']
  original?: Pick<Mapping, 'enabled' | 'proxy_protocol'>
  disabled: boolean
}>()

const forwardSourceAddress = computed({
  // 切换 UDP 时与提交逻辑一致，切回 TCP 仍可恢复原来的 v1 草稿。
  get: () => props.kind === 'udp' && version.value === 'v1' ? undefined : version.value ?? undefined,
  set: selected => { version.value = selected ?? null },
})
const reconnect = computed(() => props.original?.enabled
  && (props.original.proxy_protocol ?? undefined) !== forwardSourceAddress.value)
</script>

<template>
  <a-form-item label="转发来源地址" html-for="mapping-forward-source-address">
    <template #extra>
      开启后通过 HAProxy PROXY 协议传递原始来源 IP 和端口。v1 仅支持 TCP，v2 支持 TCP 与 UDP。
      {{ kind === 'udp' ? '目标服务须能解析每个 UDP 数据报前的协议头。' : '目标服务须能解析 TCP 连接开头的协议头。' }}
      目标服务不支持时请关闭。
    </template>
    <Select id="mapping-forward-source-address" v-model:value="forwardSourceAddress" :disabled="disabled" allow-clear style="width: 180px">
      <Select.Option value="v1" :disabled="kind === 'udp'">PROXY v1（TCP）</Select.Option>
      <Select.Option value="v2">PROXY v2</Select.Option>
    </Select>
    <a-alert v-if="reconnect" class="protocol-change" type="warning" show-icon message="保存后会断开此映射的现有连接。" />
  </a-form-item>
</template>

<style scoped>
.protocol-change { margin-block-start: 8px; }
</style>
