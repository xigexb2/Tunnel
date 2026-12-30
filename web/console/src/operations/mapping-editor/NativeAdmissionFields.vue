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
import { businessGroups, comparableAdmission, protocolRestriction, type BusinessProtocols, type Ingress } from './native-admission'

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

/** 以当前生效配置为准，避免把待重试版本误当成仍在服务的版本 */
const reconnect = computed(() => {
  const original = props.original
  if (!original?.enabled) return false
  if (props.ingress !== original.kind) return true
  const current = comparableAdmission({
    kind: props.ingress,
    business_protocols: protocols.value,
    first_data_timeout_secs: timeoutSecs.value,
    server_speaks_first: serverFirst.value,
  })
  return JSON.stringify(current) !== JSON.stringify(comparableAdmission(original))
})
/** 控制下拉框已选标签的占用高度，更多选项可在下方展开核对 */
const visibleTagCount = 3
const selected = computed(() => new Set(protocols.value))
const selectedGroups = computed(() => businessGroups[props.ingress].map(group => ({
  label: group.label,
  options: group.options.filter(option => selected.value.has(option.value)),
})).filter(group => group.options.length))

/** 从已选清单移除单项，保留其他协议的选择顺序 */
function removeProtocol(value: BusinessProtocols[number]) {
  if (!props.busy) protocols.value = protocols.value?.filter(name => name !== value)
}

/** 切换到不支持筛选的方式时，只允许取消已选项，避免无提示地放开限制 */
const choices = computed(() => businessGroups[props.ingress].map(group => ({
  ...group,
  options: group.options.map(option => ({
    ...option,
    disabled: Boolean(restriction.value && !selected.value.has(option.value)),
  })),
})))

/** 根据协议覆盖关系提示放行范围，避免把通用 TLS 当成特定应用 */
const protocolHint = computed(() => {
  if (restriction.value) return restriction.value + (filtering.value ? '，请调整配置或清空已选协议。' : '。')
  const active = selected.value
  if (!tcp.value) {
    const specific = ['http3', 'doq', 'smb_quic', 'mqtt_quic', 'libp2p_quic', 'moq', 'rtp_quic'] as const
    if (active.has('quic')) return 'QUIC 放行所有可识别的 QUIC 连接。只允许特定应用时请取消 QUIC，单独选择 HTTP/3 等应用协议。'
    if (specific.some(name => active.has(name))) return 'HTTP/3 等 QUIC 应用需要访问方在握手中声明对应的 ALPN。'
    return ''
  }
  const hints = []
  if (active.has('tls')) hints.push('TLS 放行通用 TLS 握手，不限制具体应用。')
  if (active.has('https') || active.has('mqtts') || active.has('dot')) {
    hints.push('HTTPS、MQTTS 和 DoT 需要访问方在 TLS 握手中声明对应的 ALPN。')
  }
  if (active.has('http') || active.has('http2') || active.has('websocket')) {
    hints.push('HTTP 包括明文 HTTP/1 和 HTTP/2。HTTP/2 与 WebSocket 选项也只识别明文。')
  }
  if (active.has('doh')) hints.push('DoH 仅识别上游已卸载 TLS 后的明文 HTTP/1 请求。')
  if (active.has('grpc_web') || active.has('webdav') || active.has('ipp') || active.has('http_connect')
    || active.has('soap') || active.has('upnp')) hints.push('gRPC-Web、WebDAV 等应用仅识别明文 HTTP/1 请求。')
  if (active.has('mqtt')) hints.push('MQTT 只识别明文，加密连接请选择 MQTTS。')
  return hints.join('')
})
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
    :extra="filtering ? '清空已选业务协议后可开启。' : 'MySQL、SMTP 等服务会先向访问方发送问候语，需开启此项。'">
    <a-switch id="mapping-server-first" aria-label="允许目标先发数据" v-model:checked="serverFirst"
      :disabled="busy || filtering" />
    <a-alert v-if="serverFirst" class="admission-warning" type="warning" show-icon
      :message="target !== 'tcp' ? '请关闭此选项或选择 TCP 目标。' : '网关会立即连接目标，探测连接也可能收到问候语。访问方仍须在首包超时前发送数据。'" />
  </a-form-item>
  <a-form-item v-if="!targetFirst" label="业务协议（多选）" html-for="mapping-business-protocols">
    <a-select id="mapping-business-protocols" :key="ingress" aria-label="业务协议" mode="multiple" show-search
      option-filter-prop="search" v-model:value="protocols" :options="choices" :max-tag-count="visibleTagCount" allow-clear
      :disabled="busy || Boolean(restriction && !filtering)" placeholder="不筛选，可搜索协议名称或分类" />
    <template #extra>
      <details v-if="selected.size > visibleTagCount" :key="ingress" class="selected-protocols">
        <summary>查看已选协议（{{ selected.size }} 项）</summary>
        <div class="protocol-groups">
          <div v-for="group in selectedGroups" :key="group.label" class="protocol-group">
            <div>{{ group.label }}</div>
            <a-button v-for="item in group.options" :key="item.value" size="small" :disabled="busy"
              :aria-label="'移除 ' + item.label" @click="removeProtocol(item.value)">
              {{ item.label }} <span aria-hidden="true">×</span>
            </a-button>
          </div>
        </div>
      </details>
      <div v-if="!restriction">留空跳过协议识别。选择后，首包匹配任一所选协议才会转发。</div>
      <div v-if="protocolHint" aria-live="polite">{{ protocolHint }}</div>
    </template>
  </a-form-item>
  <a-form-item v-if="tcp" label="首包超时（秒）" html-for="mapping-first-data-timeout" required
    :extra="filtering ? '1–120 秒。从建立连接起计时，超时仍无法识别协议则断开。' : '1–120 秒。从建立连接起计时，超时未收到访问方的首字节则断开。'">
    <a-input-number id="mapping-first-data-timeout" aria-label="首包超时（秒）" v-model:value="timeoutSecs"
      :min="1" :max="120" :precision="0" :disabled="busy" />
  </a-form-item>
  <a-alert v-if="reconnect" class="admission-reconnect" type="warning" show-icon
    message="入口协议或首包设置变更生效后，会断开此映射的现有连接。" />
  <NativeProxyProtocolField v-if="ingress === target" v-model="proxy" :kind="ingress" :original="original" :disabled="busy" />
</template>

<style scoped>
.admission-warning { margin-block-start: 8px; }
.admission-reconnect { margin-block-end: 20px; }
.selected-protocols { margin-block: 4px; }
.selected-protocols summary { cursor: pointer; min-height: 24px; color: var(--console-muted); }
.protocol-groups { max-height: 14rem; overflow: auto; }
.protocol-group { margin-block: 6px; }
.protocol-group .ant-btn { margin-block: 4px; margin-inline-end: 6px; }
</style>
