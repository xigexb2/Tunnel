<script setup lang="ts">
import { computed, reactive, useId } from 'vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import type { MappingType } from '../mapping-fields'

type RouteMode = 'http' | 'websocket'
const props = defineProps<{
  initial: MappingType; initialRoute: RouteMode; webAvailable: boolean; nativeAvailable: boolean; visitorAvailable: boolean
}>()
const emit = defineEmits<{ select: [type: MappingType, routeMode: RouteMode]; close: [] }>()
const formId = 'mapping-type-form-' + useId()
const available = (type: MappingType) => type === 'route' || (type === 'native' ? props.nativeAvailable : props.visitorAvailable)
const draft = reactive<{ type?: MappingType; mode: RouteMode }>({
  type: undefined,
  mode: props.webAvailable ? props.initialRoute : 'websocket',
})
const options = computed(() => [
  { label: '原生穿透', value: 'native', disabled: !props.nativeAvailable },
  { label: '路由穿透', value: 'route' },
  { label: '访问者穿透', value: 'visitor', disabled: !props.visitorAvailable },
])
const modes = computed(() => [
  { label: '业务路由', value: 'http', disabled: !props.webAvailable },
  { label: 'WebSocket 转 TCP/UDP', value: 'websocket' },
])
const descriptions = {
  native: '选择已登记的 TCP 或 UDP 端口，由服务器直连目标或通过客户端转发。',
  http: '发布 HTTP、HTTPS、WS 或 WSS 服务。可选择 Web 反向代理、HTTPS 透传或 TCPMUX。',
  websocket: '网关接收 WS 或 WSS 消息，将消息内容转发给 TCP 或 UDP 服务。',
  visitor: '选择来源客户端及其监听端口，再设置目标客户端和内网地址。',
}
function chooseType(type: MappingType) {
  if (!available(type)) return
  draft.type = type
  emit('select', type, draft.mode)
}
</script>

<template>
  <BusinessDrawer title="选择穿透类型" :width="520" :dirty="false" @close="emit('close')">
    <a-form :id="formId" :model="draft" layout="vertical">
      <a-form-item name="type" label="穿透类型" html-for="mapping-type" :extra="draft.type && draft.type !== 'route' ? descriptions[draft.type] : undefined">
        <a-select id="mapping-type" :value="draft.type" :options="options" placeholder="请选择穿透类型" @update:value="chooseType" />
      </a-form-item>
      <a-form-item v-if="draft.type === 'route'" name="mode" label="路由用途" html-for="mapping-route-mode" :extra="descriptions[draft.mode]">
        <a-select id="mapping-route-mode" v-model:value="draft.mode" :options="modes" @update:value="() => emit('select', 'route', draft.mode)" />
      </a-form-item>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button @click="requestClose">取消</a-button>
    </template>
  </BusinessDrawer>
</template>
