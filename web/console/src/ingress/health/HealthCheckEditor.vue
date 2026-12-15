<script setup lang="ts">
import { computed } from 'vue'
import { httpCheck, secureCheck, websocketCheck, type HealthDraft, type Transport } from './check'

const props = defineProps<{ disabled: boolean; idPrefix: string; transport: Transport }>()
const draft = defineModel<HealthDraft>({ required: true })
const options = [
  { value: 'off', label: '不启用' },
  { value: 'tcp', label: 'TCP 连接' },
  { value: 'udp', label: 'UDP 收发' },
  { value: 'tls', label: 'TLS 握手' },
  { value: 'http', label: 'HTTP 请求' },
  { value: 'https', label: 'HTTPS 请求' },
  { value: 'ws', label: 'WS 握手' },
  { value: 'wss', label: 'WSS 握手' },
]
const numeric = [
  { key: 'interval', label: '检查间隔（秒）', max: 3600 },
  { key: 'timeout', label: '检查超时（秒）', max: 30 },
  { key: 'threshold', label: '连续失败阈值', max: 20 },
] as const
const available = computed(() => options.filter(item => item.value === 'off'
  || (props.transport !== 'mixed' && (props.transport === 'udp') === (item.value === 'udp'))))
const incompatible = computed(() => !available.value.some(item => item.value === draft.value.kind))
const choices = computed(() => incompatible.value
  ? options.map(item => ({ ...item, disabled: !available.value.includes(item) })) : available.value)
const methods = [{ label: 'GET', value: 'GET' }, { label: 'HEAD', value: 'HEAD' }]
const advanced = computed(() => {
  const { kind, recovery, maxLatency, method, contains, excludes } = draft.value
  const labels: string[] = []
  if (recovery != null && recovery !== 1) labels.push('连续成功 ' + recovery + ' 次恢复')
  if (maxLatency != null) labels.push('耗时 ≤ ' + maxLatency + ' ms')
  if (httpCheck(kind)) {
    if (method === 'HEAD') labels.push('HEAD')
    else if (contains || excludes) labels.push('检查响应正文')
  }
  return labels.join(' · ') || '使用默认值'
})
const help = computed(() => {
  if (props.transport === 'mixed') return '同一路径下有 TCP 和 UDP 两种目标。需统一目标协议后才能启用健康检查。'
  if (incompatible.value) return '目标协议已变化，请重新选择健康检查方式或关闭检查。'
  if (websocketCheck(draft.value.kind)) return '检查 WebSocket 升级握手，预期状态码为 101。'
  if (draft.value.kind === 'udp') return '超时前须收到回包。填写预期内容时，整个回包须匹配。报文最多 1024 字节。'
  if (draft.value.kind !== 'off') return '检查超时须小于或等于检查间隔。达到连续失败阈值后暂停向异常目标分配流量。'
})

function update<K extends keyof HealthDraft>(field: K, value: HealthDraft[K]) {
  draft.value = { ...draft.value, [field]: value }
}
</script>

<template>
  <section class="health-editor" aria-label="健康检查">
    <a-form-item label="健康检查" :html-for="idPrefix + '-kind'" :extra="help" :validate-status="incompatible ? 'error' : undefined">
      <a-select :id="idPrefix + '-kind'" :value="draft.kind" :options="choices" :disabled="disabled || (transport === 'mixed' && !incompatible)"
        @update:value="update('kind', $event as HealthDraft['kind'])" />
    </a-form-item>
    <template v-if="draft.kind !== 'off' && !incompatible">
      <div class="health-fields timing">
        <a-form-item v-for="field in numeric" :key="field.key" :label="field.label" :html-for="idPrefix + '-' + field.key" required>
          <a-input-number :id="idPrefix + '-' + field.key" :value="draft[field.key]" :min="1" :max="field.max"
            :precision="0" :disabled="disabled" @update:value="update(field.key, $event == null ? null : Number($event))" />
        </a-form-item>
      </div>
      <a-form-item v-if="secureCheck(draft.kind)" label="证书域名（SNI）" :html-for="idPrefix + '-server-name'"
        extra="用于 TLS 握手和服务端证书校验。">
        <a-input :id="idPrefix + '-server-name'" :value="draft.serverName" :maxlength="253" :disabled="disabled"
          placeholder="例如 api.example.com" @update:value="update('serverName', $event)" />
      </a-form-item>
      <div v-if="httpCheck(draft.kind) || websocketCheck(draft.kind)" class="health-fields">
        <a-form-item label="检查路径" :html-for="idPrefix + '-path'">
          <a-input :id="idPrefix + '-path'" :value="draft.path" :maxlength="512" :disabled="disabled"
            placeholder="留空使用 /" @update:value="update('path', $event)" />
        </a-form-item>
        <a-form-item v-if="httpCheck(draft.kind)" label="正常状态码" :html-for="idPrefix + '-statuses'"
          extra="留空接受 200 至 399。最多填写 32 个，用逗号分隔。">
          <a-input :id="idPrefix + '-statuses'" :value="draft.statuses" :disabled="disabled" placeholder="例如 200, 204, 301"
            @update:value="update('statuses', $event)" />
        </a-form-item>
        <a-form-item class="headers" label="检查请求头" :html-for="idPrefix + '-headers'">
          <a-textarea :id="idPrefix + '-headers'" :value="draft.headers" :rows="2" :disabled="disabled"
            placeholder="每行一个，例如 X-Service: status" @update:value="update('headers', $event)" />
        </a-form-item>
      </div>
      <div v-if="draft.kind === 'udp'" class="health-fields">
        <a-form-item label="发送报文（十六进制）" :html-for="idPrefix + '-payload'">
          <a-textarea :id="idPrefix + '-payload'" :value="draft.payload" :rows="2" :disabled="disabled"
            placeholder="留空发送空数据报" @update:value="update('payload', $event)" />
        </a-form-item>
        <a-form-item label="预期回包（十六进制）" :html-for="idPrefix + '-expected'">
          <a-textarea :id="idPrefix + '-expected'" :value="draft.expected" :rows="2" :disabled="disabled"
            placeholder="留空接受任意回包" @update:value="update('expected', $event)" />
        </a-form-item>
      </div>
      <details class="advanced">
        <summary>高级条件 <span>{{ advanced }}</span></summary>
        <div class="health-fields">
          <a-form-item label="连续成功恢复阈值" :html-for="idPrefix + '-recovery'" required extra="连续成功 1 至 20 次后恢复接入。">
            <a-input-number :id="idPrefix + '-recovery'" :value="draft.recovery" :min="1" :max="20" :precision="0"
              :disabled="disabled" @update:value="update('recovery', $event == null ? null : Number($event))" />
          </a-form-item>
          <a-form-item label="响应耗时上限（毫秒）" :html-for="idPrefix + '-latency'" extra="留空只检查超时，填写时不能超过检查超时。">
            <a-input-number :id="idPrefix + '-latency'" :value="draft.maxLatency" :min="1" :precision="0" placeholder="不限"
              :disabled="disabled" @update:value="update('maxLatency', $event == null ? null : Number($event))" />
          </a-form-item>
        </div>
        <template v-if="httpCheck(draft.kind)">
          <a-form-item label="请求方法" :html-for="idPrefix + '-method'"
            :extra="draft.method === 'HEAD' ? 'HEAD 只检查响应头和状态码。' : '检查正文前 64 KiB，每项最多 256 个 UTF-8 字节。超出范围仍无法判定时检查失败。'">
            <a-select :id="idPrefix + '-method'" :value="draft.method" :options="methods" :disabled="disabled"
              @update:value="update('method', $event as HealthDraft['method'])" />
          </a-form-item>
          <div v-if="draft.method === 'GET'" class="health-fields">
            <a-form-item label="正文必须包含" :html-for="idPrefix + '-contains'">
              <a-textarea :id="idPrefix + '-contains'" :value="draft.contains" :rows="2" placeholder="留空不检查" :disabled="disabled"
                @update:value="update('contains', $event)" />
            </a-form-item>
            <a-form-item label="正文禁止包含" :html-for="idPrefix + '-excludes'">
              <a-textarea :id="idPrefix + '-excludes'" :value="draft.excludes" :rows="2" placeholder="留空不检查" :disabled="disabled"
                @update:value="update('excludes', $event)" />
            </a-form-item>
          </div>
        </template>
      </details>
    </template>
  </section>
</template>

<style scoped>
.health-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); column-gap: 12px; }
.timing { grid-template-columns: repeat(3, minmax(0, 1fr)); }
.health-editor :deep(.ant-input-number) { width: 100%; }
.advanced { border: 1px solid var(--console-border); border-radius: 8px; padding-inline: 12px; margin-bottom: 16px; }
.advanced summary { cursor: pointer; padding-block: 12px; }
.advanced summary span { color: var(--console-muted); margin-inline-start: 8px; font-size: 13px; }
.headers { grid-column: 1 / -1; }
@media (max-width: 560px) { .health-fields { grid-template-columns: minmax(0, 1fr); } }
</style>
