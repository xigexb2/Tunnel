<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { Checkbox } from 'ant-design-vue'
import { getPublicRoutePorts, type PublicKind, type PublicRoutePort } from '../public-api'

const props = defineProps<{ busy: boolean; kind: PublicKind; endpointIds?: string[] }>()
const port = defineModel<number | undefined>('port')
const tls = defineModel<boolean>('tls', { required: true })
const http3 = defineModel<boolean>('http3', { required: true })
const redirect = defineModel<boolean>('redirect', { required: true })
const available = ref<PublicRoutePort[]>([])
const loading = ref(false)
const error = ref('')
const lifetime = new AbortController()
const modes = [{ value: 'plain', label: 'HTTP / WS' }, { value: 'tls', label: 'HTTPS / WSS' }]
const mode = computed({
  get: () => tls.value ? 'tls' : 'plain',
  set: value => { tls.value = value === 'tls' },
})
const protocol = computed(() => props.kind === 'http' && tls.value ? 'https' : props.kind)
const ports = computed(() => available.value
  .filter(row => row[protocol.value])
  .map(row => ({ value: row.port, label: String(row.port) })))
const selectedPort = computed(() => available.value.find(row => row.port === port.value))
const canHttp3 = computed(() => tls.value && selectedPort.value?.http3 === true)
const currentUnavailable = computed(() => port.value != null && !loading.value && !error.value
  && !selectedPort.value?.[protocol.value])

function validate() {
  if (loading.value) throw new Error('正在加载端口资源，请稍后保存')
  if (error.value) throw new Error('请重新加载端口资源后保存')
  if (currentUnavailable.value) throw new Error('请选择已授权且支持当前协议的监听端口')
  if (props.kind === 'http' && tls.value && http3.value && !canHttp3.value) {
    throw new Error('请关闭 HTTP/3 或选择同号 UDP 可用的端口')
  }
}
defineExpose({ validate })

watch(port, value => {
  if (props.kind === 'http' && (value == null || available.value.some(row => row.port === value && !row.http3))) http3.value = false
})
watch(tls, enabled => { if (!enabled) http3.value = false })

async function refresh() {
  if (loading.value || props.busy) return
  error.value = ''
  loading.value = true
  try {
    const ids = (props.endpointIds ?? []).map(id => id.trim()).filter(Boolean)
    const query = ids.length ? `?endpoint_ids=${encodeURIComponent(ids.join(','))}` : ''
    const result = await getPublicRoutePorts(lifetime.signal, query)
    lifetime.signal.throwIfAborted()
    available.value = result
  } catch (reason) {
    if (!lifetime.signal.aborted) error.value = reason instanceof Error ? reason.message : '加载业务监听端口失败'
  } finally {
    loading.value = false
  }
}

watch(() => props.endpointIds, () => {
  if (port.value != null) port.value = undefined
  void refresh()
})

onMounted(refresh)
onUnmounted(() => lifetime.abort())
</script>

<template>
  <div class="web-listener-fields">
    <a-alert v-if="error" type="error" show-icon :message="error">
      <template #action><a-button size="small" :disabled="busy || loading" @click="refresh">重试</a-button></template>
    </a-alert>
    <div class="web-listener-inputs" :class="{ 'tcp-only': kind !== 'http' }">
      <a-form-item label="监听端口" html-for="public-listen-port" required
        :validate-status="currentUnavailable ? 'warning' : undefined"
        :help="currentUnavailable ? '所选端口当前不可用，请检查端口资源。' : undefined"
        extra="可与其他路由共用 TCP 端口，启用时自动监听。">
        <div class="port-select">
          <a-select id="public-listen-port" v-model:value="port" :options="ports"
            :loading="loading" :disabled="busy || loading" placeholder="选择端口资源"
            not-found-content="请在端口资源中登记并授权可用端口" show-search option-filter-prop="label" />
          <a-button :disabled="busy || loading" aria-label="刷新可用监听端口" @click="refresh">刷新</a-button>
        </div>
      </a-form-item>
      <a-form-item v-if="kind === 'http'" label="外部协议" html-for="public-web-mode" required
        :extra="tls ? '网关使用业务域名证书，自动处理 WSS 升级。' : 'HTTP 和 WS 共用入口，自动处理 WebSocket 升级。'">
        <a-select id="public-web-mode" v-model:value="mode" :options="modes" :disabled="busy" />
      </a-form-item>
    </div>
    <div v-if="kind === 'http' && tls && port != null" class="web-listener-inputs">
      <a-form-item>
        <Checkbox v-model:checked="redirect" :disabled="busy">将同端口的 HTTP 请求重定向至 HTTPS</Checkbox>
      </a-form-item>
      <a-form-item :extra="canHttp3 ? undefined : '启用 HTTP/3 需要同号 UDP 端口可用。'">
        <Checkbox v-model:checked="http3" :disabled="busy || loading || (!canHttp3 && !http3)">启用 HTTP/3</Checkbox>
      </a-form-item>
    </div>
  </div>
</template>

<style scoped>
.web-listener-inputs { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.web-listener-inputs.tcp-only { grid-template-columns: minmax(0, 1fr); }
.port-select { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px; }
.ant-alert { margin-block-end: 12px; }
@media (max-width: 560px) { .web-listener-inputs { grid-template-columns: minmax(0, 1fr); gap: 0; } }
</style>
