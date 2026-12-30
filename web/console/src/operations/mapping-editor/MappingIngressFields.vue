<!--
  选择映射入口协议，区分独立端口与访问者的配置范围

  创建时间：2026-12-30T12:06:37+08:00
  版本：0.0.9
  作者：xigexb
-->
<script setup lang="ts">
import { computed } from 'vue'
import type { BusinessProtocols, Ingress } from './native-admission'
import type { VisitorMode } from './visitor-source'

const props = defineProps<{ native: boolean; editing: boolean; busy: boolean }>()
const protocol = defineModel<Ingress>('protocol', { required: true })
const accessMode = defineModel<VisitorMode>('accessMode', { required: true })
const protocols = defineModel<BusinessProtocols>('protocols')
/** 仅当前抽屉保留未选入口的勾选项，切回时恢复原有筛选 */
const drafts: Record<Ingress, BusinessProtocols> = { tcp: [], udp: [] }
const controlId = computed(() => props.native ? 'mapping-kind' : 'visitor-ingress-protocol')
const transport = computed({
  get: () => protocol.value,
  set: (next: Ingress) => {
    if (props.native) {
      drafts[protocol.value] = protocols.value ?? []
      protocols.value = drafts[next]
    }
    protocol.value = next
  },
})
</script>

<template>
  <a-form-item label="入口协议" :html-for="controlId" required>
    <a-select :id="controlId" aria-label="入口协议" v-model:value="transport" :disabled="busy || (!native && editing)"
      :options="[{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }]" />
  </a-form-item>
  <a-form-item v-if="!native" label="访问方式" html-for="visitor-access-mode" required>
    <a-select id="visitor-access-mode" v-model:value="accessMode" :disabled="busy || editing" :options="[
      { value: 'relay', label: '网关中继' },
      { value: 'private', label: protocol === 'tcp' ? '私有中继（STCP）' : '私有中继（SUDP）' },
      { value: 'direct', label: '优先直连（XTCP）', disabled: protocol !== 'tcp' },
    ]" />
  </a-form-item>
</template>
