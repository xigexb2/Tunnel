<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { message } from 'ant-design-vue'
import { ApiError } from '../../api'
import { formatByteRate, formatBytes, formatDuration } from '../../display/quantities'
import BusinessDrawer from '../../layout/BusinessDrawer.vue'
import RecordTime from '../../lists/RecordTime.vue'
import { describeRate } from '../bandwidth-fields'
import { getActiveLink, type ActiveLink } from './api'
import { linkKind, linkSpeed, type LinkSample, type LinkSpeed } from './presentation'

const props = defineProps<{
  initial: ActiveLink
  name: string
  deviceLabel: (id: string) => string
  canManage: (link: ActiveLink) => boolean
}>()
const emit = defineEmits<{ close: []; operate: [link: ActiveLink, mode: 'limit' | 'close'] }>()
const link = ref(props.initial)
const ended = ref(false)
const error = ref('')
const speed = ref<LinkSpeed>({})
const lifetime = new AbortController()
const observedAt = ref(Date.now())
let sample: LinkSample | undefined
let pending: AbortController | undefined
let timer: number

/** 独立刷新当前详情，列表分页或筛选后仍能跟踪选定连接。 */
async function refresh(force = false) {
  if (pending && !force) return
  pending?.abort()
  const request = new AbortController()
  pending = request
  const signal = AbortSignal.any([lifetime.signal, request.signal])
  try {
    const next = await getActiveLink(props.initial.id, signal)
    if (signal.aborted) return
    observedAt.value = Date.now()
    speed.value = linkSpeed(next, observedAt.value, sample)
    sample = { time: observedAt.value, up: next.bytes_up, down: next.bytes_down }
    link.value = next
    error.value = ''
  } catch (reason) {
    if (signal.aborted) return
    if (reason instanceof ApiError && reason.status === 404) {
      ended.value = true
      window.clearInterval(timer)
    } else {
      error.value = reason instanceof Error ? reason.message : '无法刷新链路详情'
    }
  } finally {
    if (pending === request) pending = undefined
  }
}

async function copyId() {
  try {
    await navigator.clipboard.writeText(link.value.id)
    message.success('已复制链路 ID')
  } catch {
    message.error('无法访问剪贴板，请选择链路 ID 后复制')
  }
}

onMounted(() => {
  void refresh()
  timer = window.setInterval(() => { if (!document.hidden && !ended.value) void refresh() }, 3000)
})
onBeforeUnmount(() => {
  lifetime.abort()
  pending?.abort()
  window.clearInterval(timer)
})

defineExpose({ refresh })
</script>

<template>
  <BusinessDrawer title="活动链路详情" :width="630" @close="emit('close')">
    <template #summary>{{ name }} · {{ linkKind(link.kind) }}</template>
    <a-alert v-if="ended" type="info" show-icon message="该链路已结束，以下为最后一次读取的数据。" class="link-detail-feedback" />
    <a-alert v-else-if="error" type="error" show-icon :message="error" class="link-detail-feedback" />
    <a-descriptions class="link-facts" :column="1" size="small" bordered>
      <a-descriptions-item label="链路 ID"><code>{{ link.id }}</code> <a-button type="link" size="small" @click="copyId">复制</a-button></a-descriptions-item>
      <a-descriptions-item label="映射路径"><code>{{ link.path || '—' }}</code></a-descriptions-item>
      <a-descriptions-item label="协议 / 传输">{{ linkKind(link.kind) }} / {{ link.transport || '—' }}</a-descriptions-item>
      <a-descriptions-item label="来源地址">{{ link.peer || '—' }}</a-descriptions-item>
      <a-descriptions-item label="入口端点">{{ link.endpoint_id || '服务器入口' }}<span v-if="link.endpoint_path"> · {{ link.endpoint_path }}</span></a-descriptions-item>
      <a-descriptions-item v-if="link.endpoint_id" label="Endpoint 路径">{{ link.route_mode === 'endpoint_direct' ? '客户端直连 Endpoint' : link.route_mode === 'server_relay' ? 'Server 中继 Endpoint' : '路径未上报' }}</a-descriptions-item>
      <a-descriptions-item label="提供端客户端">{{ link.provider ? deviceLabel(link.provider) : '—' }}</a-descriptions-item>
      <a-descriptions-item v-if="link.visitor" label="访问端客户端">{{ deviceLabel(link.visitor) }}</a-descriptions-item>
      <a-descriptions-item label="建立时间"><RecordTime :seconds="link.started_at_ms / 1000" /></a-descriptions-item>
      <a-descriptions-item label="最近活动"><RecordTime :seconds="link.last_activity_at_ms / 1000" /></a-descriptions-item>
      <a-descriptions-item label="持续时间">{{ formatDuration(Math.max(0, observedAt - link.started_at_ms)) }}</a-descriptions-item>
      <a-descriptions-item label="累计流量">入向 {{ formatBytes(link.bytes_up) }} ／ 出向 {{ formatBytes(link.bytes_down) }}</a-descriptions-item>
      <a-descriptions-item label="当前速率">入向 {{ formatByteRate(speed.up) }} ／ 出向 {{ formatByteRate(speed.down) }}</a-descriptions-item>
      <a-descriptions-item label="链路限速">
        入向 {{ describeRate(link.bandwidth?.ingress, '继承默认') }} ／ 出向 {{ describeRate(link.bandwidth?.egress, '继承默认') }}
      </a-descriptions-item>
      <a-descriptions-item label="状态">{{ ended ? '已结束' : link.closing ? '正在断开' : '通信中' }}</a-descriptions-item>
    </a-descriptions>
    <template #footer>
      <a-button v-if="!ended" @click="refresh(true)">刷新</a-button>
      <template v-if="!ended && !link.closing && canManage(link)">
        <a-button v-if="link.can_limit !== false" @click="emit('operate', link, 'limit')">限速</a-button>
        <a-button danger @click="emit('operate', link, 'close')">断开</a-button>
      </template>
    </template>
  </BusinessDrawer>
</template>

<style scoped>
.link-detail-feedback { margin-block-end: 12px; }
.link-facts :deep(.ant-descriptions-view) { overflow-wrap: anywhere; }
</style>
