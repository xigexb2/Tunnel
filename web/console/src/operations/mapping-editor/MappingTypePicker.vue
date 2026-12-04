<script setup lang="ts">
import { computed, reactive, useId } from 'vue'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import type { MappingType } from '../mapping-fields'

const props = defineProps<{ initial: MappingType; nativeAvailable: boolean; visitorAvailable: boolean }>()
const emit = defineEmits<{ select: [type: MappingType]; close: [] }>()
const formId = 'mapping-type-form-' + useId()
const available = (type: MappingType) => type === 'route' || (type === 'native' ? props.nativeAvailable : props.visitorAvailable)
const draft = reactive<{ type: MappingType }>({ type: available(props.initial) ? props.initial : 'route' })
const options = computed(() => [
  { label: '原生穿透', value: 'native', disabled: !props.nativeAvailable },
  { label: '路由穿透', value: 'route' },
  { label: '访问者穿透', value: 'visitor', disabled: !props.visitorAvailable },
])
const descriptions: Record<MappingType, string> = {
  native: '选择已登记的 TCP 或 UDP 端口，以及目标客户端和内网地址。',
  route: '使用业务域名发布 Web 服务，或通过 WebSocket、TCPMUX 转发内网服务。',
  visitor: '选择来源客户端及其监听端口，再设置目标客户端和内网地址。',
}
</script>

<template>
  <BusinessDrawer title="选择穿透类型" :width="520" :dirty="false" @close="emit('close')">
    <a-form :id="formId" :model="draft" layout="vertical" @finish="emit('select', draft.type)">
      <a-form-item name="type" label="穿透类型" html-for="mapping-type" :extra="descriptions[draft.type]">
        <a-select id="mapping-type" v-model:value="draft.type" :options="options" />
      </a-form-item>
    </a-form>
    <template #footer="{ requestClose }">
      <a-button @click="requestClose">取消</a-button>
      <a-button type="primary" html-type="submit" :form="formId" :disabled="!available(draft.type)">继续</a-button>
    </template>
  </BusinessDrawer>
</template>
