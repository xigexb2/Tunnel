<script setup lang="ts">
import { computed, watch } from 'vue'
import HttpHeaderRules from './HttpHeaderRules.vue'
import { targetProtocols, webProtocol, websocketProtocol, type TargetAdapter, type TargetProtocol } from './mapping-target'

const props = defineProps<{ ingress: 'tcp' | 'udp', sourceAddress?: boolean, disabled?: boolean }>()
const target = defineModel<TargetProtocol>('target', { required: true })
const idleMs = defineModel<number | undefined>('idleMs')
const adapter = defineModel<TargetAdapter>('adapter', { required: true })
const protocols = targetProtocols.map(value => ({ value, label: value.toUpperCase() }))
const methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map(value => ({ label: value, value }))
const encodings = [
  { value: 'raw', label: '原始 Body' }, { value: 'query', label: 'URL 参数' }, { value: 'json', label: 'JSON Body' },
  { value: 'form', label: '表单 Body（URL 编码）' }, { value: 'multipart', label: 'FormData' },
]
const http = computed(() => webProtocol(target.value))
const websocket = computed(() => websocketProtocol(target.value))
const headerRules = computed({
  get: () => adapter.value.request_headers ?? [],
  set: request_headers => { adapter.value = { ...adapter.value, request_headers } },
})

watch(() => adapter.value.method, method => {
  if (method === 'GET' || method === 'HEAD') adapter.value.encoding = 'query'
})
</script>

<template>
  <a-form-item label="目标协议" html-for="target-protocol" required>
    <a-select id="target-protocol" v-model:value="target" :options="protocols" />
  </a-form-item>
  <p v-if="props.ingress === 'tcp' && target !== 'tcp'" class="target-hint">
    TCP 每条消息使用 2 字节大端长度前缀，回复采用相同格式。可在同一连接内连续发送消息。
  </p>
  <a-form-item v-if="props.ingress === 'udp' && target === 'tcp'" label="TCP 连接空闲超时（毫秒）" html-for="target-idle" required
    extra="同一 UDP 来源复用内网 TCP 连接。超过此时长无数据时关闭连接。">
    <a-input-number id="target-idle" v-model:value="idleMs" :min="1000" :max="300000" :precision="0" />
  </a-form-item>
  <template v-if="http || websocket">
    <a-form-item :label="websocket ? 'WebSocket 路径' : 'HTTP 请求路径'" html-for="target-request-path" extra="留空使用 /。">
      <a-input id="target-request-path" v-model:value="adapter.path" placeholder="例如 /ingest" :maxlength="1024" />
    </a-form-item>
    <p v-if="websocket" class="target-hint">每条消息作为一个 WebSocket 二进制消息转发，回复以消息为单位返回。</p>
    <div v-if="http" class="adapter-fields">
      <a-form-item label="请求方法" html-for="target-http-method">
        <a-select id="target-http-method" v-model:value="adapter.method" :options="methods" />
      </a-form-item>
      <a-form-item label="参数格式" html-for="target-http-encoding"
        :extra="adapter.encoding === 'json' ? '二进制数据编码为 Base64URL 字符串。' : undefined">
        <a-select id="target-http-encoding" v-model:value="adapter.encoding"
          :options="['GET', 'HEAD'].includes(adapter.method) ? encodings.filter(item => item.value === 'query') : encodings" />
      </a-form-item>
      <a-form-item v-if="adapter.encoding !== 'raw'" label="参数名" html-for="target-http-key" required>
        <a-input id="target-http-key" v-model:value="adapter.key" :maxlength="64" placeholder="例如 payload" />
      </a-form-item>
    </div>
    <HttpHeaderRules v-model="headerRules" :title="websocket ? '握手请求头' : '目标请求头'"
      :source-address="sourceAddress" :disabled="disabled" />
  </template>
</template>

<style scoped>
.target-hint { margin: -8px 0 14px; color: var(--console-muted); }
.adapter-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0 12px; }
@media (max-width: 480px) { .adapter-fields { grid-template-columns: minmax(0, 1fr); } }
</style>
