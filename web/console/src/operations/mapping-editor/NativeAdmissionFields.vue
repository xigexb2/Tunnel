<!--
  配置原生端口的首包准入、UDP 会话策略与来源地址转发

  创建时间：2026-12-30T12:07:11+08:00
  版本：0.0.9
  作者：xigexb
-->
<script setup lang="ts">
import { computed } from 'vue'
import type { Mapping } from '../../api'
import NativeProxyProtocolField from '../../ingress/NativeProxyProtocolField.vue'
import type { TargetProtocol } from './mapping-target'
import { businessOptions, protocolRestriction, type BusinessProtocols, type Ingress } from './native-admission'

const props = defineProps<{ ingress: Ingress; target: TargetProtocol; original?: Mapping; busy: boolean }>()
const protocols = defineModel<BusinessProtocols>('protocols')
const timeoutSecs = defineModel<number>('timeoutSecs')
const serverFirst = defineModel<boolean>('serverFirst')
const proxy = defineModel<Mapping['proxy_protocol']>('proxy')
const mode = defineModel<'session' | 'request'>('mode', { required: true })
const responses = defineModel<number>('responses', { required: true })
const timeoutMs = defineModel<number>('timeoutMs', { required: true })

const tcp = computed(() => props.ingress === 'tcp')
const targetFirst = computed(() => tcp.value && serverFirst.value)
const filtering = computed(() => Boolean(protocols.value?.length))
const restriction = computed(() => protocolRestriction(props.ingress !== props.target, !tcp.value && mode.value === 'request'))
/** 切换到不支持筛选的方式时，只允许取消已选项，避免无提示地放开限制 */
const choices = computed(() => businessOptions[props.ingress].map(option => ({
  ...option,
  disabled: props.busy || Boolean(restriction.value && !protocols.value?.includes(option.value)),
})))

/** 限制勾选值为入口支持的协议，并统一保存顺序 */
function selectProtocols(values: unknown[]) {
  protocols.value = choices.value.filter(option => values.includes(option.value)).map(option => option.value)
}
</script>

<template>
  <template v-if="ingress === 'udp' && target === 'udp'">
    <a-form-item label="UDP 转发策略" html-for="mapping-udp-mode">
      <a-select id="mapping-udp-mode" aria-label="UDP 转发策略" v-model:value="mode" :disabled="busy"
        :options="[{ label: '按来源复用会话', value: 'session' }, { label: '按请求限制响应', value: 'request' }]" />
    </a-form-item>
    <div v-if="mode === 'request'" class="udp-budget">
      <a-form-item label="最多响应次数" html-for="mapping-udp-responses" extra="填 0 只转发请求" required>
        <a-input-number id="mapping-udp-responses" aria-label="最多响应次数" v-model:value="responses"
          :min="0" :max="1024" :precision="0" :disabled="busy" />
      </a-form-item>
      <a-form-item label="响应超时（毫秒）" html-for="mapping-udp-timeout" extra="填 0 只转发请求" required>
        <a-input-number id="mapping-udp-timeout" aria-label="响应超时（毫秒）" v-model:value="timeoutMs"
          :min="0" :max="60000" :precision="0" :disabled="busy" />
      </a-form-item>
    </div>
  </template>
  <a-form-item v-if="tcp && (target === 'tcp' || serverFirst)" label="允许目标先发数据" html-for="mapping-server-first"
    :extra="filtering ? '取消所有业务协议后可开启。' : '仅用于 MySQL、SMTP 等需要目标先发问候语的服务。'">
    <a-switch id="mapping-server-first" aria-label="允许目标先发数据" v-model:checked="serverFirst"
      :disabled="busy || filtering" />
    <a-alert v-if="serverFirst" class="admission-warning" type="warning" show-icon
      :message="target !== 'tcp' ? '请关闭此选项或选择 TCP 目标。' : '将跳过首包等待和协议筛选。即使访问方不发数据，探测连接也会到达目标。'" />
  </a-form-item>
  <a-form-item v-if="!targetFirst" label="业务协议（可多选）">
    <a-checkbox-group id="mapping-business-protocols" role="group" aria-label="业务协议" tabindex="-1"
      :value="protocols" :options="choices" @update:value="selectProtocols" />
    <template #extra>
      <span v-if="restriction">{{ restriction }}。{{ filtering ? '请调整配置或取消勾选。' : '' }}</span>
      <template v-else>
        不选则不筛选，勾选后仅放行匹配任一选项的流量。
        {{ tcp ? '仅识别明文协议，不适用于 HTTPS 或 MQTT over TLS。' : 'QUIC 包含 HTTP/3。如只允许 HTTP/3，请单独勾选 HTTP/3。' }}
      </template>
    </template>
  </a-form-item>
  <a-form-item v-if="tcp && !serverFirst" label="首包超时（秒）" html-for="mapping-first-data-timeout" required
    :extra="filtering ? '1–120 秒。从建立连接起计时，超时仍无法识别协议则断开。' : '1–120 秒。从建立连接起计时，超时未收到数据则断开。'">
    <a-input-number id="mapping-first-data-timeout" aria-label="首包超时（秒）" v-model:value="timeoutSecs"
      :min="1" :max="120" :precision="0" :disabled="busy" />
  </a-form-item>
  <NativeProxyProtocolField v-if="ingress === target" v-model="proxy" :kind="ingress" :original="original" :disabled="busy" />
</template>

<style scoped>
.admission-warning { margin-block-start: 8px; }
</style>
